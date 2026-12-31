package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"loom/internal/dns"
)

func TestAllowlistMatch(t *testing.T) {
	al := NewAllowlist(nil)

	shouldMatch := []string{
		"discord.com",
		"DISCORD.COM:443",
		"updates.discord.com",
		"gateway.discord.gg",
		"cdn.discordapp.com.",
		"dl.discordapp.net",
		"media.discordapp.net:443",
		"discord.gg",
		"voice.discord.media",
		"discordcdn.com",
		"media.discordcdn.com:443",
	}
	for _, host := range shouldMatch {
		if !al.Match(host) {
			t.Errorf("expected allowlist match for %q", host)
		}
	}

	shouldNotMatch := []string{
		"notdiscord.com",
		"evil-discord.com",
		"discord.com.evil.org",
		"google.com:443",
		"127.0.0.1:443",
		"",
	}
	for _, host := range shouldNotMatch {
		if al.Match(host) {
			t.Errorf("expected allowlist rejection for %q", host)
		}
	}
}

// buildLargePostQuantumClientHello constructs a valid TLS 1.3 ClientHello record > 1800 bytes
// with a large key_share extension (1216B X25519MLKEM768-like payload) placed BEFORE server_name.
func buildLargePostQuantumClientHello(sni string) []byte {
	var exts []byte

	// 1. Supported Versions (0x002b)
	exts = appendUint16(exts, 0x002b)
	exts = appendUint16(exts, 3)
	exts = append(exts, 2, 0x03, 0x04)

	// 2. Large Post-Quantum Key Share (0x0033) placed before SNI to push SNI past 1400 bytes.
	pqKeyShare := make([]byte, 1216)
	for i := range pqKeyShare {
		pqKeyShare[i] = byte(i*7 + 3)
	}
	keyShareEntry := make([]byte, 0, 4+len(pqKeyShare))
	keyShareEntry = appendUint16(keyShareEntry, 0x11ec) // X25519MLKEM768 group ID
	keyShareEntry = appendUint16(keyShareEntry, uint16(len(pqKeyShare)))
	keyShareEntry = append(keyShareEntry, pqKeyShare...)

	exts = appendUint16(exts, 0x0033)
	exts = appendUint16(exts, uint16(2+len(keyShareEntry)))
	exts = appendUint16(exts, uint16(len(keyShareEntry)))
	exts = append(exts, keyShareEntry...)

	// 3. Server Name Indication (0x0000)
	sniBytes := []byte(sni)
	sniExtLen := 2 + 1 + 2 + len(sniBytes)
	exts = appendUint16(exts, 0x0000)
	exts = appendUint16(exts, uint16(sniExtLen))
	exts = appendUint16(exts, uint16(1+2+len(sniBytes)))
	exts = append(exts, 0x00)
	exts = appendUint16(exts, uint16(len(sniBytes)))
	exts = append(exts, sniBytes...)

	// 4. Trailing Padding (0x0015) after SNI (matches BoringSSL/Chromium layout) so total > 1800B.
	pad := make([]byte, 512)
	exts = appendUint16(exts, 0x0015)
	exts = appendUint16(exts, uint16(len(pad)))
	exts = append(exts, pad...)

	var body []byte
	body = append(body, 0x03, 0x03)              // legacy_version TLS 1.2
	body = append(body, make([]byte, 32)...)     // random
	body = append(body, 32)                      // session_id len
	body = append(body, make([]byte, 32)...)     // session_id
	body = appendUint16(body, 6)                 // cipher_suites len
	body = append(body, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03)
	body = append(body, 1, 0x00)                 // compression_methods
	body = appendUint16(body, uint16(len(exts))) // extensions len
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = TLSHandshakeClientHello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, TLSHeaderLen+len(hs))
	rec[0] = TLSRecordHandshake
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[TLSHeaderLen:], hs)
	return rec
}

func appendUint16(b []byte, v uint16) []byte {
	var tmp [2]byte
	binary.BigEndian.PutUint16(tmp[:], v)
	return append(b, tmp[:]...)
}

func buildSmallClassicClientHello(sni string) []byte {
	var exts []byte
	exts = appendUint16(exts, 0x002b)
	exts = appendUint16(exts, 3)
	exts = append(exts, 2, 0x03, 0x04)

	sniBytes := []byte(sni)
	sniExtLen := 2 + 1 + 2 + len(sniBytes)
	exts = appendUint16(exts, 0x0000)
	exts = appendUint16(exts, uint16(sniExtLen))
	exts = appendUint16(exts, uint16(1+2+len(sniBytes)))
	exts = append(exts, 0x00)
	exts = appendUint16(exts, uint16(len(sniBytes)))
	exts = append(exts, sniBytes...)

	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 32)
	body = append(body, make([]byte, 32)...)
	body = appendUint16(body, 6)
	body = append(body, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03)
	body = append(body, 1, 0x00)
	body = appendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = TLSHandshakeClientHello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, TLSHeaderLen+len(hs))
	rec[0] = TLSRecordHandshake
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[TLSHeaderLen:], hs)
	return rec
}

type chunkedReader struct {
	data    []byte
	maxRead int
}

func (c *chunkedReader) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), min(c.maxRead, len(c.data)))
	copy(p[:n], c.data[:n])
	c.data = c.data[n:]
	return n, nil
}

func TestPostQuantumClientHelloReadSNIAndRecordSplit(t *testing.T) {
	const sni = "gateway.discord.gg"
	orig := buildLargePostQuantumClientHello(sni)
	if len(orig) <= 1600 {
		t.Fatalf("expected >1600 byte ClientHello, got %d", len(orig))
	}

	// Simulate fragmented TCP stream returning <= 173 bytes per Read().
	got, isHello, err := ReadInitialRecord(&chunkedReader{data: orig, maxRead: 173})
	if err != nil {
		t.Fatalf("ReadInitialRecord error: %v", err)
	}
	if !isHello {
		t.Fatal("expected isClientHello=true")
	}
	if !bytes.Equal(got, orig) {
		t.Fatalf("ReadInitialRecord truncated or altered bytes: got %d want %d", len(got), len(orig))
	}

	start, end, parsedSNI, ok := FindSNIOffset(got)
	if !ok {
		t.Fatal("FindSNIOffset failed on >1600B Post-Quantum ClientHello")
	}
	if parsedSNI != sni {
		t.Fatalf("parsedSNI = %q, want %q", parsedSNI, sni)
	}
	if start < 1200 {
		t.Fatalf("expected SNI offset >1200 after PQ key_share, got %d", start)
	}

	sniMid := start + (end-start)/2
	splitRecs, err := SplitTLSRecords(got, 1, sniMid-TLSHeaderLen)
	if err != nil {
		t.Fatalf("SplitTLSRecords error: %v", err)
	}
	if len(splitRecs) != 3 {
		t.Fatalf("expected 3 TLS records, got %d", len(splitRecs))
	}

	var reassembledPayload []byte
	for i, rec := range splitRecs {
		if len(rec) <= TLSHeaderLen {
			t.Fatalf("record %d too short: %d", i, len(rec))
		}
		if rec[0] != TLSRecordHandshake || rec[1] != 0x03 || rec[2] != 0x01 {
			t.Fatalf("record %d invalid header: %x", i, rec[:3])
		}
		declLen := int(binary.BigEndian.Uint16(rec[3:5]))
		if declLen != len(rec)-TLSHeaderLen {
			t.Fatalf("record %d length mismatch: header=%d actual=%d", i, declLen, len(rec)-TLSHeaderLen)
		}
		if bytes.Contains(rec, []byte(sni)) {
			t.Fatalf("record %d still contains unbroken SNI %q", i, sni)
		}
		reassembledPayload = append(reassembledPayload, rec[TLSHeaderLen:]...)
	}

	if !bytes.Equal(reassembledPayload, orig[TLSHeaderLen:]) {
		t.Fatal("reassembled TLS record payloads do not match original ClientHello payload")
	}
}

func TestVodafoneSplitChunksReassembly(t *testing.T) {
	const sni = "discord.com"
	orig := buildLargePostQuantumClientHello(sni)

	t.Run("tlsrec_1byte_sni_tcp", func(t *testing.T) {
		chunks := buildChunks(orig, StrategySpec{
			Name:        "tlsrec_1byte_sni_tcp",
			Kind:        SplitTLSRec1AndSNI,
			SeparateTCP: true,
			InterDelay:  2 * time.Millisecond,
		})
		if len(chunks) != 3 {
			t.Fatalf("expected 3 separate TLS records, got %d", len(chunks))
		}
		var payload []byte
		for i, c := range chunks {
			if c[0] != TLSRecordHandshake || int(binary.BigEndian.Uint16(c[3:5])) != len(c)-TLSHeaderLen {
				t.Fatalf("chunk %d is not a valid TLS record", i)
			}
			if bytes.Contains(c, []byte(sni)) {
				t.Fatalf("chunk %d contains unbroken SNI", i)
			}
			payload = append(payload, c[TLSHeaderLen:]...)
		}
		if !bytes.Equal(payload, orig[TLSHeaderLen:]) {
			t.Fatal("payload mismatch after reassembly")
		}
	})

	t.Run("tlsrec_pos1_tcp_split", func(t *testing.T) {
		chunks := buildChunks(orig, StrategySpec{
			Name:        "tlsrec_pos1_tcp_split",
			Kind:        SplitTLSRecPos1TCPSplit,
			SeparateTCP: true,
			InterDelay:  2 * time.Millisecond,
		})
		if len(chunks) != 2 || len(chunks[0]) != TLSHeaderLen {
			t.Fatalf("expected 2 TCP chunks with 5B header first, got %d chunks (first len=%d)", len(chunks), len(chunks[0]))
		}
		stream := append(append([]byte{}, chunks[0]...), chunks[1]...)
		rec1Len := int(binary.BigEndian.Uint16(stream[3:5]))
		if rec1Len != 1 {
			t.Fatalf("first TLS record len = %d, want 1", rec1Len)
		}
		rec2Off := TLSHeaderLen + rec1Len
		rec2Len := int(binary.BigEndian.Uint16(stream[rec2Off+3 : rec2Off+5]))
		reassembled := append(append([]byte{}, stream[TLSHeaderLen:rec2Off]...), stream[rec2Off+TLSHeaderLen:rec2Off+TLSHeaderLen+rec2Len]...)
		if !bytes.Equal(reassembled, orig[TLSHeaderLen:]) {
			t.Fatal("payload mismatch after pos1 tcp split reassembly")
		}
	})

	t.Run("tlsrec_multi_small", func(t *testing.T) {
		chunks := buildChunks(orig, StrategySpec{
			Name:        "tlsrec_multi_small",
			Kind:        SplitTLSRecMultiSmall,
			SeparateTCP: true,
			InterDelay:  2 * time.Millisecond,
		})
		if len(chunks) != 4 {
			t.Fatalf("expected 4 small TLS records, got %d", len(chunks))
		}
		var payload []byte
		for i, c := range chunks {
			if c[0] != TLSRecordHandshake || int(binary.BigEndian.Uint16(c[3:5])) != len(c)-TLSHeaderLen {
				t.Fatalf("chunk %d is not a valid TLS record", i)
			}
			if bytes.Contains(c, []byte(sni)) {
				t.Fatalf("chunk %d contains unbroken SNI", i)
			}
			payload = append(payload, c[TLSHeaderLen:]...)
		}
		if !bytes.Equal(payload, orig[TLSHeaderLen:]) {
			t.Fatal("payload mismatch after multi-small reassembly")
		}
	})

	t.Run("tlsrec_sni_chop_tcp", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			rec  []byte
		}{
			{name: "pq", rec: orig},
			{name: "classic", rec: buildSmallClassicClientHello("updates.discord.com")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				sniStart, sniEnd, sniName, ok := FindSNIOffset(tc.rec)
				if !ok {
					t.Fatal("FindSNIOffset failed")
				}
				chunks := buildChunks(tc.rec, StrategySpec{
					Name:        "tlsrec_sni_chop_tcp",
					Kind:        SplitTLSRecSNIChop,
					SeparateTCP: true,
					InterDelay:  6 * time.Millisecond,
				})
				if len(chunks) < 5 {
					t.Fatalf("expected >= 5 chopped TLS records, got %d", len(chunks))
				}
				var payload []byte
				sniChunkCount := 0
				off := TLSHeaderLen
				for i, c := range chunks {
					if c[0] != TLSRecordHandshake || int(binary.BigEndian.Uint16(c[3:5])) != len(c)-TLSHeaderLen {
						t.Fatalf("chunk %d is not a valid TLS record", i)
					}
					if bytes.Contains(c, []byte(sniName)) {
						t.Fatalf("chunk %d contains unbroken SNI %q", i, sniName)
					}
					pLen := len(c) - TLSHeaderLen
					if off >= sniStart && off < sniEnd {
						sniChunkCount++
						if pLen < 2 || pLen > 4 {
							t.Fatalf("SNI chunk %d len = %d, want 2..4 bytes", i, pLen)
						}
					}
					off += pLen
					payload = append(payload, c[TLSHeaderLen:]...)
				}
				if sniChunkCount < 3 {
					t.Fatalf("expected >= 3 SNI chunks, got %d", sniChunkCount)
				}
				if !bytes.Equal(payload, tc.rec[TLSHeaderLen:]) {
					t.Fatal("payload mismatch after sni_chop reassembly")
				}
			})
		}
	})
}

func TestReadInitialRecordPassthroughNonTLS(t *testing.T) {
	samples := [][]byte{
		[]byte("PING gateway\r\n"),
		[]byte("ABC"),
	}
	for _, sample := range samples {
		r := bytes.NewReader(sample)
		head, isHello, err := ReadInitialRecord(r)
		if err != nil {
			t.Fatalf("ReadInitialRecord(%q) error: %v", sample, err)
		}
		if isHello {
			t.Fatalf("expected isHello=false for %q", sample)
		}
		rest, _ := io.ReadAll(r)
		combined := append(head, rest...)
		if !bytes.Equal(combined, sample) {
			t.Fatalf("passthrough mismatch: got %q want %q", combined, sample)
		}
	}
}

func generateSelfSignedCert(t *testing.T, hosts ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: hosts[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     hosts,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(cert)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, pool
}

func TestProxyServerAllStrategiesAndBypassEndToEnd(t *testing.T) {
	cert, pool := generateSelfSignedCert(t, "discord.com", "example.org")

	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()

	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"host":"` + r.Host + `"}`))
		}),
	}
	go func() { _ = httpSrv.Serve(tlsLn) }()
	defer httpSrv.Close()

	targetAddr := tlsLn.Addr().String()
	_, targetPort, _ := net.SplitHostPort(targetAddr)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	resolver := dns.NewResolver() // unused because WithDialContext is set
	srv := NewServer(
		resolver,
		StrategySpec{Name: "initial", Kind: SplitDirect},
		WithDialContext(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", targetAddr)
		}),
	)

	proxyAddr, err := srv.Start(ctx)
	if err != nil {
		t.Fatalf("proxy Start error: %v", err)
	}
	defer srv.Close()

	proxyURL, _ := url.Parse("http://" + proxyAddr)

	strategies := []StrategySpec{
		{Name: "tlsrec_sni_mid", Kind: SplitTLSRecSNIMid, SeparateTCP: false},
		{Name: "tcp_split2_tlsrec_sni", Kind: SplitTLSRecSNIPlus1, SeparateTCP: true, InterDelay: time.Millisecond, TCPSplitPos: 2},
		{Name: "tcp_split3_tlsrec_sni", Kind: SplitTLSRecSNIPlus1, SeparateTCP: true, InterDelay: time.Millisecond, TCPSplitPos: 3},
		{Name: "tcp_split2_raw", Kind: SplitDirect, SeparateTCP: true, InterDelay: time.Millisecond, TCPSplitPos: 2},
		{Name: "tcp_split1_tlsrec_sni", Kind: SplitTLSRecSNIPlus1, SeparateTCP: true, InterDelay: time.Millisecond, TCPSplitPos: 1},
		{Name: "tlsrec_sni_plus_tcp", Kind: SplitTLSRecSNIMid, SeparateTCP: true, InterDelay: time.Millisecond},
		{Name: "tlsrec_1byte_sni_tcp", Kind: SplitTLSRec1AndSNI, SeparateTCP: true, InterDelay: time.Millisecond},
		{Name: "tlsrec_pos1_tcp_split", Kind: SplitTLSRecPos1TCPSplit, SeparateTCP: true, InterDelay: time.Millisecond},
		{Name: "tlsrec_multi_small", Kind: SplitTLSRecMultiSmall, SeparateTCP: true, InterDelay: time.Millisecond},
		{Name: "tlsrec_sni_chop_tcp", Kind: SplitTLSRecSNIChop, SeparateTCP: true, InterDelay: time.Millisecond},
		{Name: "tcp_split_sni_mid", Kind: SplitTCPSNIMid, SeparateTCP: true, InterDelay: time.Millisecond},
		{Name: "tcp_split_1byte", Kind: SplitTCPFirstByte, SeparateTCP: true, InterDelay: time.Millisecond},
		{Name: "tcp_split_2byte_multi", Kind: SplitTCPMulti, SeparateTCP: true, InterDelay: time.Millisecond},
		{Name: "tlsrec_1byte_and_sni", Kind: SplitTLSRec1AndSNI, SeparateTCP: false},
		{Name: "direct_doh", Kind: SplitDirect},
	}

	for _, strat := range strategies {
		t.Run("discord_"+strat.Name, func(t *testing.T) {
			srv.SetStrategy(strat)
			tr := &http.Transport{
				Proxy:             http.ProxyURL(proxyURL),
				TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: "discord.com"},
				DisableKeepAlives: true,
			}
			client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
			resp, err := client.Get("https://discord.com:" + targetPort + "/test")
			if err != nil {
				t.Fatalf("request failed under strategy %s: %v", strat.Name, err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "discord.com") {
				t.Fatalf("unexpected response (%d): %s", resp.StatusCode, body)
			}
		})
	}

	// Non-Discord domain must pass through cleanly without ClientHello splitting.
	t.Run("non_discord_passthrough", func(t *testing.T) {
		srv.SetStrategy(StrategySpec{Name: "tlsrec_1byte_and_sni", Kind: SplitTLSRec1AndSNI})
		tr := &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: "example.org"},
			DisableKeepAlives: true,
		}
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		resp, err := client.Get("https://example.org:" + targetPort + "/ok")
		if err != nil {
			t.Fatalf("non-discord passthrough failed: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
	})
}

func TestRelayHalfClose(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()

	go func() {
		conn, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		data, _ := io.ReadAll(conn)
		_, _ = conn.Write(append([]byte("ECHO:"), data...))
	}()

	frontLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer frontLn.Close()

	appConn, err := net.Dial("tcp", frontLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer appConn.Close()

	proxyClient, err := frontLn.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer proxyClient.Close()

	remote, err := net.Dial("tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()

	done := make(chan error, 1)
	go func() {
		done <- Relay(NewBufferedConn(proxyClient), remote)
	}()

	if _, err := appConn.Write([]byte("hello-gateway")); err != nil {
		t.Fatal(err)
	}
	if err := appConn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}

	got, err := io.ReadAll(appConn)
	if err != nil {
		t.Fatalf("ReadAll error: %v", err)
	}
	if string(got) != "ECHO:hello-gateway" {
		t.Fatalf("echo mismatch: got %q want %q", string(got), "ECHO:hello-gateway")
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Relay error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Relay timed out waiting for half-close")
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestProxyRateLimitedDiagnosticsAndStats(t *testing.T) {
	var logBuf syncBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := NewServer(
		dns.NewResolver(),
		StrategySpec{Name: "tlsrec_sni_mid", Kind: SplitTLSRecSNIMid},
		WithLogger(logger),
		WithDialContext(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, errors.New("simulated dial failure")
		}),
	)

	proxyAddr, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	srv.EnableStartupErrorLog(60*time.Second, 20)

	sendConnect := func(host string) {
		c, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer c.Close()
		_, _ = c.Write([]byte("CONNECT " + host + ":443 HTTP/1.1\r\nHost: " + host + ":443\r\n\r\n"))
		_, _ = io.ReadAll(c)
	}

	for range 10 {
		sendConnect("discord.com")
	}
	for range 4 {
		sendConnect("dl.discordapp.net")
	}
	for range 5 {
		sendConnect("example.org")
	}

	conns, errs := srv.Stats()
	if conns != 19 {
		t.Fatalf("Stats() conns = %d, want 19", conns)
	}
	if errs != 19 {
		t.Fatalf("Stats() errs = %d, want 19", errs)
	}

	logs := logBuf.String()
	if got := strings.Count(logs, `host=discord.com`); got != 1 {
		t.Fatalf("expected rate-limited 1 warn for discord.com, got %d\nlogs:\n%s", got, logs)
	}
	if got := strings.Count(logs, `host=dl.discordapp.net`); got != 1 {
		t.Fatalf("expected rate-limited 1 warn for dl.discordapp.net, got %d\nlogs:\n%s", got, logs)
	}
	if got := strings.Count(logs, `reason=allowlist_bypass host=example.org`); got != 1 {
		t.Fatalf("expected rate-limited 1 allowlist_bypass warn for example.org, got %d\nlogs:\n%s", got, logs)
	}
}

func startLocalHTTPSGatewayForProxyTest(t *testing.T, host string) (addr string, pool *x509.CertPool, closeFn func()) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(cert)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), pool, func() {
		_ = srv.Close()
		_ = ln.Close()
	}
}

func startImmediateRSTListener(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				buf := make([]byte, 2048)
				_, _ = conn.Read(buf)
				_ = conn.Close()
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestProxyAutoEscalationOnEarlyRST(t *testing.T) {
	tlsAddr, pool, stopTLS := startLocalHTTPSGatewayForProxyTest(t, "updates.discord.com")
	defer stopTLS()
	rstAddr, stopRST := startImmediateRSTListener(t)
	defer stopRST()

	var logBuf syncBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	ladder := []StrategySpec{
		{Name: "tlsrec_sni_mid", Kind: SplitTLSRecSNIMid},
		{Name: "tlsrec_sni_plus_tcp", Kind: SplitTLSRecSNIMid, SeparateTCP: true, InterDelay: time.Millisecond},
		{Name: "tlsrec_1byte_sni_tcp", Kind: SplitTLSRec1AndSNI, SeparateTCP: true, InterDelay: time.Millisecond},
	}

	var dials atomic.Int32
	srv := NewServer(
		dns.NewResolver(),
		ladder[0],
		WithLogger(logger),
		WithEarlyReadTimeout(time.Second),
		WithEscalationBudget(5*time.Second),
		WithDialContext(func(ctx context.Context, network, addr string) (net.Conn, error) {
			n := dials.Add(1)
			// Fail first 2 dials (initial + 1st escalation) with RST/EOF, succeed on 3rd.
			if n <= 2 {
				return (&net.Dialer{}).DialContext(ctx, "tcp", rstAddr)
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", tlsAddr)
		}),
	)

	var (
		escMu      sync.Mutex
		escCalled  bool
		escOld     string
		escNew     string
		escAttempt int
	)
	escDone := make(chan struct{})
	srv.EnableEscalation(ladder, func(host string, oldSpec, newSpec StrategySpec, attempt int) {
		escMu.Lock()
		escCalled = true
		escOld = oldSpec.Name
		escNew = newSpec.Name
		escAttempt = attempt
		escMu.Unlock()
		close(escDone)
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	proxyURL, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true,
		},
		Timeout: 5 * time.Second,
	}

	resp, err := client.Get("https://updates.discord.com/")
	if err != nil {
		t.Fatalf("expected transparent escalation recovery, got error: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("unexpected response status=%d body=%q", resp.StatusCode, body)
	}

	select {
	case <-escDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for onEscalate callback")
	}

	escMu.Lock()
	if !escCalled || escOld != "tlsrec_sni_mid" || escNew != "tlsrec_1byte_sni_tcp" || escAttempt != 2 {
		t.Fatalf("unexpected escalation callback: called=%v old=%q new=%q attempt=%d", escCalled, escOld, escNew, escAttempt)
	}
	escMu.Unlock()

	if got := srv.Strategy().Name; got != "tlsrec_1byte_sni_tcp" {
		t.Fatalf("active strategy = %q, want tlsrec_1byte_sni_tcp", got)
	}
	if !strings.Contains(logBuf.String(), "calisma zamani strateji yukseltildi") {
		t.Fatalf("expected promotion INFO log, got:\n%s", logBuf.String())
	}
	if _, errs := srv.Stats(); errs != 0 {
		t.Fatalf("expected 0 proxy errors after successful escalation, got %d", errs)
	}
}

func TestProxyAutoEscalationAllFail(t *testing.T) {
	rstAddr, stopRST := startImmediateRSTListener(t)
	defer stopRST()

	var logBuf syncBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	ladder := []StrategySpec{
		{Name: "tlsrec_sni_mid", Kind: SplitTLSRecSNIMid},
		{Name: "tlsrec_sni_plus_tcp", Kind: SplitTLSRecSNIMid, SeparateTCP: true, InterDelay: time.Millisecond},
		{Name: "tlsrec_1byte_sni_tcp", Kind: SplitTLSRec1AndSNI, SeparateTCP: true, InterDelay: time.Millisecond},
	}

	srv := NewServer(
		dns.NewResolver(),
		ladder[0],
		WithLogger(logger),
		WithEarlyReadTimeout(500*time.Millisecond),
		WithEscalationBudget(3*time.Second),
		WithDialContext(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", rstAddr)
		}),
	)
	srv.EnableStartupErrorLog(60*time.Second, 20)
	srv.EnableEscalation(ladder, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	proxyURL, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		},
		Timeout: 4 * time.Second,
	}

	if _, err := client.Get("https://updates.discord.com/"); err == nil {
		t.Fatal("expected error when all escalation candidates RST")
	}

	conns, errs := srv.Stats()
	if conns != 1 || errs != 1 {
		t.Fatalf("Stats() = (%d, %d), want (1, 1)", conns, errs)
	}
	logs := logBuf.String()
	if !strings.Contains(logs, "tried_strategies=tlsrec_sni_mid,tlsrec_sni_plus_tcp,tlsrec_1byte_sni_tcp") {
		t.Fatalf("expected tried_strategies in WARN log, got:\n%s", logs)
	}
}

func TestProxyNoEscalationAfterServerHello(t *testing.T) {
	tlsAddr, pool, stopTLS := startLocalHTTPSGatewayForProxyTest(t, "discord.com")
	defer stopTLS()

	var dials atomic.Int32
	var escCalls atomic.Int32

	ladder := []StrategySpec{
		{Name: "tlsrec_sni_mid", Kind: SplitTLSRecSNIMid},
		{Name: "tlsrec_sni_plus_tcp", Kind: SplitTLSRecSNIMid, SeparateTCP: true, InterDelay: time.Millisecond},
	}

	srv := NewServer(
		dns.NewResolver(),
		ladder[0],
		WithEarlyReadTimeout(time.Second),
		WithDialContext(func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, "tcp", tlsAddr)
		}),
	)
	srv.EnableEscalation(ladder, func(string, StrategySpec, StrategySpec, int) {
		escCalls.Add(1)
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	proxyURL, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true,
		},
		Timeout: 4 * time.Second,
	}

	resp, err := client.Get("https://discord.com/")
	if err != nil {
		t.Fatalf("happy path request error: %v", err)
	}
	_ = resp.Body.Close()

	if dials.Load() != 1 {
		t.Fatalf("expected exactly 1 upstream dial, got %d", dials.Load())
	}
	if escCalls.Load() != 0 {
		t.Fatalf("expected 0 escalations after ServerHello, got %d", escCalls.Load())
	}
}

func TestProxyEarlyRelayRSTEscalation(t *testing.T) {
	cert, pool := generateSelfSignedCert(t, "updates.discord.com")
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	ladder := []StrategySpec{
		{Name: "tlsrec_sni_mid", Kind: SplitTLSRecSNIMid},
		{Name: "tlsrec_sni_plus_tcp", Kind: SplitTLSRecSNIMid, SeparateTCP: true, InterDelay: time.Millisecond},
		{Name: "tlsrec_1byte_sni_tcp", Kind: SplitTLSRec1AndSNI, SeparateTCP: true, InterDelay: time.Millisecond},
	}

	startRSTAfterBodyServer := func(t *testing.T, contentLen, sendBytes int) (addr string, closeFn func()) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				raw, err := ln.Accept()
				if err != nil {
					return
				}
				go func(rc net.Conn) {
					tc := tls.Server(rc, tlsCfg)
					if err := tc.Handshake(); err != nil {
						_ = rc.Close()
						return
					}
					br := bufio.NewReader(tc)
					for {
						line, err := br.ReadString('\n')
						if err != nil || line == "\r\n" {
							break
						}
					}
					header := "HTTP/1.1 200 OK\r\nContent-Length: " +
						strconvItoa(contentLen) + "\r\nConnection: close\r\n\r\n"
					_, _ = tc.Write([]byte(header))
					if sendBytes > 0 {
						_, _ = tc.Write(bytes.Repeat([]byte("A"), sendBytes))
					}
					time.Sleep(15 * time.Millisecond)
					if tcpConn, ok := rc.(*net.TCPConn); ok {
						_ = tcpConn.SetLinger(0)
					}
					_ = rc.Close()
				}(raw)
			}
		}()
		return ln.Addr().String(), func() { _ = ln.Close() }
	}

	t.Run("escalates_under_64KB_and_5s", func(t *testing.T) {
		targetAddr, stopTarget := startRSTAfterBodyServer(t, 32768, 512)
		defer stopTarget()

		var logBuf syncBuffer
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

		srv := NewServer(
			dns.NewResolver(),
			ladder[0],
			WithLogger(logger),
			WithEarlyReadTimeout(time.Second),
			WithDialContext(func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", targetAddr)
			}),
		)
		srv.EnableStartupErrorLog(60*time.Second, 20)

		var escCount atomic.Int32
		escDone := make(chan struct{}, 1)
		srv.EnableEscalation(ladder, func(host string, oldSpec, newSpec StrategySpec, attempt int) {
			escCount.Add(1)
			select {
			case escDone <- struct{}{}:
			default:
			}
		})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		proxyAddr, err := srv.Start(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		proxyURL, _ := url.Parse("http://" + proxyAddr)
		client := &http.Client{
			Transport: &http.Transport{
				Proxy:             http.ProxyURL(proxyURL),
				TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
				DisableKeepAlives: true,
			},
			Timeout: 5 * time.Second,
		}

		resp, err := client.Get("https://updates.discord.com/")
		if err == nil {
			_, err = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		if err == nil {
			t.Fatal("expected truncated/reset response error from early-relay RST")
		}

		select {
		case <-escDone:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for early-relay escalation; logs:\n%s", logBuf.String())
		}
		_ = srv.Close()

		if got := srv.Strategy().Name; got != "tlsrec_sni_plus_tcp" {
			t.Fatalf("active strategy = %q, want tlsrec_sni_plus_tcp", got)
		}
		if escCount.Load() != 1 {
			t.Fatalf("escCount = %d, want 1", escCount.Load())
		}

		logs := logBuf.String()
		for _, want := range []string{
			"early-relay RST sonrasi strateji yukseltildi",
			"host=updates.discord.com",
			"old=tlsrec_sni_mid",
			"new=tlsrec_sni_plus_tcp",
			"rx_bytes=",
			"elapsed_ms=",
			"proxy baglanti uyarisi",
			"strategy=tlsrec_sni_mid",
			"desync=true",
			"ch_len=",
			"tx_bytes=",
		} {
			if !strings.Contains(logs, want) {
				t.Fatalf("expected %q in logs, got:\n%s", want, logs)
			}
		}
	})

	t.Run("no_escalation_at_or_above_64KB", func(t *testing.T) {
		targetAddr, stopTarget := startRSTAfterBodyServer(t, 131072, 70*1024)
		defer stopTarget()

		var logBuf syncBuffer
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

		srv := NewServer(
			dns.NewResolver(),
			ladder[0],
			WithLogger(logger),
			WithEarlyReadTimeout(time.Second),
			WithDialContext(func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", targetAddr)
			}),
		)
		srv.EnableStartupErrorLog(60*time.Second, 20)

		var escCount atomic.Int32
		srv.EnableEscalation(ladder, func(host string, oldSpec, newSpec StrategySpec, attempt int) {
			escCount.Add(1)
		})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		proxyAddr, err := srv.Start(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		proxyURL, _ := url.Parse("http://" + proxyAddr)
		client := &http.Client{
			Transport: &http.Transport{
				Proxy:             http.ProxyURL(proxyURL),
				TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
				DisableKeepAlives: true,
			},
			Timeout: 5 * time.Second,
		}

		resp, err := client.Get("https://updates.discord.com/")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}

		time.Sleep(100 * time.Millisecond)
		if got := srv.Strategy().Name; got != "tlsrec_sni_mid" {
			t.Fatalf("strategy unexpectedly escalated after >=64KB transfer: got %q", got)
		}
		if escCount.Load() != 0 {
			t.Fatalf("expected 0 escalations after >=64KB transfer, got %d", escCount.Load())
		}
	})
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

type writeRecorderConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (w *writeRecorderConn) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.writes = append(w.writes, bytes.Clone(p))
	w.mu.Unlock()
	return w.Conn.Write(p)
}

func (w *writeRecorderConn) Snapshot() [][]byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([][]byte, len(w.writes))
	copy(out, w.writes)
	return out
}

type splitFirstWriteConn struct {
	net.Conn
	splitOnce sync.Once
	captured  []byte
}

func (c *splitFirstWriteConn) Write(p []byte) (int, error) {
	didSplit := false
	var firstErr error
	c.splitOnce.Do(func() {
		if len(p) > 10 {
			didSplit = true
			c.captured = bytes.Clone(p)
			n1, err1 := c.Conn.Write(p[:4])
			if err1 != nil {
				firstErr = err1
				return
			}
			time.Sleep(25 * time.Millisecond)
			n2, err2 := c.Conn.Write(p[4:])
			if err2 != nil {
				firstErr = err2
				return
			}
			if n1+n2 != len(p) {
				firstErr = io.ErrShortWrite
			}
		}
	})
	if didSplit {
		if firstErr != nil {
			return 0, firstErr
		}
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func TestProxyTwoPartClientHelloFullReadAndDesync(t *testing.T) {
	tlsAddr, pool, stopTLS := startLocalHTTPSGatewayForProxyTest(t, "updates.discord.com")
	defer stopTLS()

	var (
		recMu    sync.Mutex
		recorder *writeRecorderConn
	)
	strat := StrategySpec{
		Name:        "tlsrec_sni_chop_tcp",
		Kind:        SplitTLSRecSNIChop,
		SeparateTCP: true,
		InterDelay:  2 * time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := NewServer(
		dns.NewResolver(),
		strat,
		WithDialContext(func(dctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(dctx, "tcp", tlsAddr)
			if err != nil {
				return nil, err
			}
			wr := &writeRecorderConn{Conn: raw}
			recMu.Lock()
			recorder = wr
			recMu.Unlock()
			return wr, nil
		}),
	)
	proxyAddr, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	rawConn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()

	if _, err := rawConn.Write([]byte("CONNECT updates.discord.com:443 HTTP/1.1\r\nHost: updates.discord.com:443\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(rawConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("CONNECT response error: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}

	splitter := &splitFirstWriteConn{Conn: rawConn}
	tlsClient := tls.Client(splitter, &tls.Config{
		RootCAs:          pool,
		ServerName:       "updates.discord.com",
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	if err := tlsClient.Handshake(); err != nil {
		t.Fatalf("TLS handshake with two-part ClientHello failed: %v", err)
	}
	_, _ = tlsClient.Write([]byte("GET / HTTP/1.1\r\nHost: updates.discord.com\r\nConnection: close\r\n\r\n"))
	body, _ := io.ReadAll(tlsClient)
	_ = tlsClient.Close()
	if !strings.Contains(string(body), "ok") {
		t.Fatalf("expected HTTP 200 ok body, got %q", string(body))
	}

	recMu.Lock()
	wr := recorder
	recMu.Unlock()
	if wr == nil {
		t.Fatal("expected upstream writeRecorderConn to be created")
	}

	// Extract only the initial ClientHello TLS records written to upstream before subsequent handshake messages.
	wantPayloadLen := len(splitter.captured) - TLSHeaderLen
	if wantPayloadLen <= 0 {
		t.Fatal("expected captured original ClientHello")
	}
	writes := wr.Snapshot()
	var chRecords [][]byte
	var reassembled []byte
	for _, w := range writes {
		if len(reassembled) >= wantPayloadLen {
			break
		}
		if len(w) >= TLSHeaderLen && w[0] == TLSRecordHandshake {
			if bytes.Contains(w, []byte("updates.discord.com")) {
				t.Fatalf("desync write still contains unbroken SNI: %x", w)
			}
			chRecords = append(chRecords, w)
			reassembled = append(reassembled, w[TLSHeaderLen:]...)
			continue
		}
		break
	}
	if len(chRecords) < 5 {
		t.Fatalf("expected >= 5 desynced ClientHello writes, got %d", len(chRecords))
	}
	if !bytes.Equal(reassembled, splitter.captured[TLSHeaderLen:]) {
		t.Fatalf("desynced ClientHello payload mismatch: got %d bytes want %d bytes",
			len(reassembled), wantPayloadLen)
	}
}

func TestTCPSplit2FirstWriteAndReassembly(t *testing.T) {
	tlsAddr, pool, stopTLS := startLocalHTTPSGatewayForProxyTest(t, "updates.discord.com")
	defer stopTLS()

	cases := []struct {
		name      string
		spec      StrategySpec
		expectRec int
	}{
		{
			name: "tcp_split2_tlsrec_sni",
			spec: StrategySpec{
				Name:        "tcp_split2_tlsrec_sni",
				Kind:        SplitTLSRecSNIPlus1,
				SeparateTCP: true,
				InterDelay:  2 * time.Millisecond,
				TCPSplitPos: 2,
			},
			expectRec: 2,
		},
		{
			name: "tcp_split2_raw",
			spec: StrategySpec{
				Name:        "tcp_split2_raw",
				Kind:        SplitDirect,
				SeparateTCP: true,
				InterDelay:  2 * time.Millisecond,
				TCPSplitPos: 2,
			},
			expectRec: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			orig := buildSmallClassicClientHello("updates.discord.com")
			chunks := buildChunks(orig, tc.spec)
			if len(chunks) != 2 {
				t.Fatalf("expected 2 TCP chunks, got %d", len(chunks))
			}
			if !bytes.Equal(chunks[0], []byte{0x16, 0x03}) {
				t.Fatalf("first chunk = %x, want 1603", chunks[0])
			}
			joined := append(append([]byte{}, chunks[0]...), chunks[1]...)
			if tc.expectRec == 2 {
				rec1Len := int(binary.BigEndian.Uint16(joined[3:5]))
				rec1 := joined[:TLSHeaderLen+rec1Len]
				rec2Off := TLSHeaderLen + rec1Len
				rec2Len := int(binary.BigEndian.Uint16(joined[rec2Off+3 : rec2Off+5]))
				rec2 := joined[rec2Off : rec2Off+TLSHeaderLen+rec2Len]
				if rec2Off+TLSHeaderLen+rec2Len != len(joined) {
					t.Fatalf("unexpected joined TLS record length: got %d want %d", rec2Off+TLSHeaderLen+rec2Len, len(joined))
				}
				if bytes.Contains(rec1, []byte("updates.discord.com")) || bytes.Contains(rec2, []byte("updates.discord.com")) {
					t.Fatal("SNI was not broken across TLS records")
				}
				reassembled := append(append([]byte{}, rec1[TLSHeaderLen:]...), rec2[TLSHeaderLen:]...)
				if !bytes.Equal(reassembled, orig[TLSHeaderLen:]) {
					t.Fatal("TLS record payload mismatch after reassembly")
				}
			} else if !bytes.Equal(joined, orig) {
				t.Fatal("raw split reassembly mismatch")
			}

			var (
				recMu    sync.Mutex
				recorder *writeRecorderConn
			)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			srv := NewServer(
				dns.NewResolver(),
				tc.spec,
				WithDialContext(func(dctx context.Context, network, addr string) (net.Conn, error) {
					raw, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(dctx, "tcp", tlsAddr)
					if err != nil {
						return nil, err
					}
					wr := &writeRecorderConn{Conn: raw}
					recMu.Lock()
					recorder = wr
					recMu.Unlock()
					return wr, nil
				}),
			)
			proxyAddr, err := srv.Start(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()

			proxyURL, _ := url.Parse("http://" + proxyAddr)
			client := &http.Client{
				Transport: &http.Transport{
					Proxy: http.ProxyURL(proxyURL),
					TLSClientConfig: &tls.Config{
						RootCAs:          pool,
						MinVersion:       tls.VersionTLS12,
						MaxVersion:       tls.VersionTLS12,
						CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
					},
					DisableKeepAlives: true,
				},
				Timeout: 5 * time.Second,
			}

			resp, err := client.Get("https://updates.discord.com/")
			if err != nil {
				t.Fatalf("TLS 1.2 request failed under %s: %v", tc.name, err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || string(body) != "ok" {
				t.Fatalf("unexpected response (%d): %q", resp.StatusCode, string(body))
			}

			recMu.Lock()
			wr := recorder
			recMu.Unlock()
			if wr == nil {
				t.Fatal("expected writeRecorderConn")
			}
			writes := wr.Snapshot()
			if len(writes) < 2 {
				t.Fatalf("expected >= 2 upstream writes, got %d", len(writes))
			}
			if !bytes.Equal(writes[0], []byte{0x16, 0x03}) {
				t.Fatalf("first upstream TCP write = %x, want exact 2 bytes 1603", writes[0])
			}
			if tc.expectRec == 2 {
				if bytes.Contains(writes[1], []byte("updates.discord.com")) {
					t.Fatal("second write still contains unbroken SNI")
				}
			}
		})
	}
}
