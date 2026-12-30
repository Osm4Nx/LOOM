package dns

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func buildTestDNSResponse(query []byte, rcode uint8, answers []testRR) []byte {
	resp := make([]byte, len(query))
	copy(resp, query)
	// QR=1, RD=1, RA=1, rcode
	resp[2] = 0x81
	resp[3] = 0x80 | (rcode & 0x0F)
	binary.BigEndian.PutUint16(resp[6:8], uint16(len(answers)))

	for _, ans := range answers {
		if ans.usePtr {
			// Compression pointer back to question name at offset 12 (0xC00C).
			resp = append(resp, 0xC0, 0x0C)
		} else {
			resp = append(resp, encodeTestName(ans.name)...)
		}
		var hdr [10]byte
		binary.BigEndian.PutUint16(hdr[0:2], ans.rrType)
		binary.BigEndian.PutUint16(hdr[2:4], ClassIN)
		binary.BigEndian.PutUint32(hdr[4:8], ans.ttl)
		binary.BigEndian.PutUint16(hdr[8:10], uint16(len(ans.rdata)))
		resp = append(resp, hdr[:]...)
		resp = append(resp, ans.rdata...)
	}
	return resp
}

type testRR struct {
	usePtr bool
	name   string
	rrType uint16
	ttl    uint32
	rdata  []byte
}

func encodeTestName(name string) []byte {
	var out []byte
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			l := i - start
			if l > 0 {
				out = append(out, byte(l))
				out = append(out, name[start:i]...)
			}
			start = i + 1
		}
	}
	return append(out, 0x00)
}

func extractQuestion(pkt []byte) (string, uint16, error) {
	if len(pkt) < 17 {
		return "", 0, errors.New("short query")
	}
	off := 12
	var labels []byte
	for off < len(pkt) {
		l := int(pkt[off])
		off++
		if l == 0 {
			break
		}
		if off+l > len(pkt) {
			return "", 0, errors.New("bad label")
		}
		if len(labels) > 0 {
			labels = append(labels, '.')
		}
		labels = append(labels, pkt[off:off+l]...)
		off += l
	}
	if off+4 > len(pkt) {
		return "", 0, errors.New("missing qtype")
	}
	qtype := binary.BigEndian.Uint16(pkt[off : off+2])
	return string(labels), qtype, nil
}

func TestWireQueryAndParseResponse(t *testing.T) {
	q, err := buildQuery("gateway.discord.gg", TypeA)
	if err != nil {
		t.Fatalf("buildQuery error: %v", err)
	}
	domain, qtype, err := extractQuestion(q)
	if err != nil {
		t.Fatalf("extractQuestion error: %v", err)
	}
	if domain != "gateway.discord.gg" || qtype != TypeA {
		t.Fatalf("got (%q, %d), want (%q, %d)", domain, qtype, "gateway.discord.gg", TypeA)
	}

	// Include CNAME + two A records with compression pointers.
	resp := buildTestDNSResponse(q, RcodeSuccess, []testRR{
		{usePtr: true, rrType: TypeCNAME, ttl: 300, rdata: encodeTestName("edge.discord.gg")},
		{usePtr: false, name: "edge.discord.gg", rrType: TypeA, ttl: 120, rdata: []byte{162, 159, 135, 232}},
		{usePtr: true, rrType: TypeA, ttl: 45, rdata: []byte{162, 159, 136, 232}},
	})

	addrs, minTTL, rcode, err := parseResponse(resp)
	if err != nil {
		t.Fatalf("parseResponse error: %v", err)
	}
	if rcode != RcodeSuccess {
		t.Fatalf("rcode = %d, want 0", rcode)
	}
	if minTTL != 45 {
		t.Fatalf("minTTL = %d, want 45", minTTL)
	}
	if len(addrs) != 2 || addrs[0].String() != "162.159.135.232" || addrs[1].String() != "162.159.136.232" {
		t.Fatalf("unexpected addrs: %v", addrs)
	}
}

func TestParseResponseMalformedSafety(t *testing.T) {
	// Cyclic compression pointer at offset 12 pointing to itself (0xC00C).
	cyclic := []byte{
		0x00, 0x00, 0x81, 0x80,
		0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xC0, 0x0C,
		0x00, 0x01, 0x00, 0x01,
	}
	if _, _, _, err := parseResponse(cyclic); err == nil {
		t.Fatal("expected error for cyclic compression pointer")
	}

	if _, _, _, err := parseResponse([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error for truncated packet")
	}
}

func TestClampTTL(t *testing.T) {
	if got := clampTTL(0); got != 0 {
		t.Fatalf("clampTTL(0) = %v, want 0", got)
	}
	if got := clampTTL(5); got != MinTTL {
		t.Fatalf("clampTTL(5) = %v, want %v", got, MinTTL)
	}
	if got := clampTTL(999999); got != MaxTTL {
		t.Fatalf("clampTTL(999999) = %v, want %v", got, MaxTTL)
	}
	if got := clampTTL(0x80000001); got != 0 {
		t.Fatalf("clampTTL(overflow) = %v, want 0", got)
	}
}

func tlsPoolForServer(t *testing.T, srv *httptest.Server) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return pool
}

func TestResolverDoHIPv4CacheAndCoalesce(t *testing.T) {
	var queries atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/dns-query" {
			http.Error(w, "bad method/path", http.StatusBadRequest)
			return
		}
		if r.Header.Get("Content-Type") != dohMediaType {
			http.Error(w, "bad content-type", http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		domain, qtype, err := extractQuestion(body)
		if err != nil {
			http.Error(w, "bad dns", http.StatusBadRequest)
			return
		}
		queries.Add(1)

		var answers []testRR
		switch {
		case domain == "discord.com" && qtype == TypeA:
			answers = []testRR{{usePtr: true, rrType: TypeA, ttl: 60, rdata: []byte{162, 159, 137, 232}}}
		case domain == "ipv6only.discord.gg" && qtype == TypeAAAA:
			ip := netip.MustParseAddr("2606:4700::1").As16()
			answers = []testRR{{usePtr: true, rrType: TypeAAAA, ttl: 60, rdata: ip[:]}}
		case domain == "missing.discord.gg":
			w.Header().Set("Content-Type", dohMediaType)
			_, _ = w.Write(buildTestDNSResponse(body, RcodeNameError, nil))
			return
		}

		w.Header().Set("Content-Type", dohMediaType)
		_, _ = w.Write(buildTestDNSResponse(body, RcodeSuccess, answers))
	}))
	defer srv.Close()

	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	tr := srv.Client().Transport.(*http.Transport)
	res := NewResolver(
		WithProviders([]Provider{{
			Name:        "mock-doh",
			BootstrapIP: host,
			Port:        port,
			Host:        "127.0.0.1",
			Path:        "/dns-query",
		}}),
		WithTLSConfig(tr.TLSClientConfig),
		WithClock(clock),
	)

	// 10 concurrent lookups should coalesce into 1 upstream query.
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addrs, err := res.Resolve(context.Background(), "DISCORD.COM.")
			if err != nil {
				t.Errorf("Resolve error: %v", err)
				return
			}
			if len(addrs) != 1 || addrs[0].String() != "162.159.137.232" {
				t.Errorf("unexpected addrs: %v", addrs)
			}
		}()
	}
	wg.Wait()

	if got := queries.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced upstream query, got %d", got)
	}
	if res.ActiveProvider() != "mock-doh" {
		t.Fatalf("ActiveProvider = %q, want mock-doh", res.ActiveProvider())
	}

	// Cache hit within TTL: still 1 query.
	advance(30 * time.Second)
	if _, err := res.Resolve(context.Background(), "discord.com"); err != nil {
		t.Fatal(err)
	}
	if got := queries.Load(); got != 1 {
		t.Fatalf("expected cache hit (1 query), got %d", got)
	}

	// Advance past 60s TTL: triggers new upstream query.
	advance(35 * time.Second)
	if _, err := res.Resolve(context.Background(), "discord.com"); err != nil {
		t.Fatal(err)
	}
	if got := queries.Load(); got != 2 {
		t.Fatalf("expected cache expiry refetch (2 queries), got %d", got)
	}

	// IPv6 fallback when A returns 0 answers.
	addrs6, err := res.Resolve(context.Background(), "ipv6only.discord.gg")
	if err != nil {
		t.Fatalf("ipv6 fallback error: %v", err)
	}
	if len(addrs6) != 1 || addrs6[0].String() != "2606:4700::1" {
		t.Fatalf("unexpected v6 addrs: %v", addrs6)
	}

	// NXDOMAIN.
	if _, err := res.Resolve(context.Background(), "missing.discord.gg"); !errors.Is(err, ErrNXDOMAIN) {
		t.Fatalf("expected ErrNXDOMAIN, got %v", err)
	}

	// IP literal bypasses network.
	before := queries.Load()
	lit, err := res.Resolve(context.Background(), "1.1.1.1")
	if err != nil || len(lit) != 1 || lit[0].String() != "1.1.1.1" {
		t.Fatalf("unexpected literal resolve: %v %v", lit, err)
	}
	if queries.Load() != before {
		t.Fatal("IP literal should not query DoH")
	}
}

func TestResolverProviderFailover(t *testing.T) {
	badSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream failure", http.StatusInternalServerError)
	}))
	defer badSrv.Close()

	goodSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", dohMediaType)
		_, _ = w.Write(buildTestDNSResponse(body, RcodeSuccess, []testRR{
			{usePtr: true, rrType: TypeA, ttl: 60, rdata: []byte{162, 159, 138, 232}},
		}))
	}))
	defer goodSrv.Close()

	badHost, badPort, _ := net.SplitHostPort(badSrv.Listener.Addr().String())
	goodHost, goodPort, _ := net.SplitHostPort(goodSrv.Listener.Addr().String())

	pool := tlsPoolForServer(t, badSrv)
	pool.AddCert(goodSrv.Certificate())

	tr := goodSrv.Client().Transport.(*http.Transport)
	tlsCfg := tr.TLSClientConfig.Clone()
	tlsCfg.RootCAs = pool

	res := NewResolver(
		WithProviders([]Provider{
			{Name: "primary-fail", BootstrapIP: badHost, Port: badPort, Host: "127.0.0.1"},
			{Name: "secondary-ok", BootstrapIP: goodHost, Port: goodPort, Host: "127.0.0.1"},
		}),
		WithTLSConfig(tlsCfg),
	)

	addrs, err := res.Resolve(context.Background(), "cdn.discordapp.com")
	if err != nil {
		t.Fatalf("expected failover success, got %v", err)
	}
	if len(addrs) != 1 || addrs[0].String() != "162.159.138.232" {
		t.Fatalf("unexpected addrs: %v", addrs)
	}
	if res.ActiveProvider() != "secondary-ok" {
		t.Fatalf("ActiveProvider = %q, want secondary-ok", res.ActiveProvider())
	}
}

func TestDefaultProvidersCoverage(t *testing.T) {
	providers := DefaultProviders()
	wantIPs := map[string]bool{
		"1.1.1.1":      false,
		"1.0.0.1":      false,
		"8.8.8.8":      false,
		"8.8.4.4":      false,
		"9.9.9.9":      false,
		"94.140.14.14": false,
	}
	for _, p := range providers {
		if _, ok := wantIPs[p.BootstrapIP]; ok {
			wantIPs[p.BootstrapIP] = true
		}
	}
	for ip, found := range wantIPs {
		if !found {
			t.Fatalf("missing bootstrap DoH IP %s in DefaultProviders()", ip)
		}
	}
}

func TestResolverStaggeredRaceAndHealthyPromotion(t *testing.T) {
	var slowCalls atomic.Int32
	slowSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slowCalls.Add(1)
		select {
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
			return
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", dohMediaType)
		_, _ = w.Write(buildTestDNSResponse(body, RcodeSuccess, []testRR{
			{usePtr: true, rrType: TypeA, ttl: 60, rdata: []byte{1, 2, 3, 4}},
		}))
	}))
	defer slowSrv.Close()

	var fastCalls atomic.Int32
	fastSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fastCalls.Add(1)
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", dohMediaType)
		_, _ = w.Write(buildTestDNSResponse(body, RcodeSuccess, []testRR{
			{usePtr: true, rrType: TypeA, ttl: 60, rdata: []byte{162, 159, 137, 232}},
		}))
	}))
	defer fastSrv.Close()

	slowHost, slowPort, _ := net.SplitHostPort(slowSrv.Listener.Addr().String())
	fastHost, fastPort, _ := net.SplitHostPort(fastSrv.Listener.Addr().String())

	pool := tlsPoolForServer(t, slowSrv)
	pool.AddCert(fastSrv.Certificate())

	tr := fastSrv.Client().Transport.(*http.Transport)
	tlsCfg := tr.TLSClientConfig.Clone()
	tlsCfg.RootCAs = pool

	res := NewResolver(
		WithProviders([]Provider{
			{Name: "blocked-slow", BootstrapIP: slowHost, Port: slowPort, Host: "127.0.0.1"},
			{Name: "healthy-fast", BootstrapIP: fastHost, Port: fastPort, Host: "127.0.0.1"},
		}),
		WithTimeout(1500*time.Millisecond),
		WithStaggerDelay(50*time.Millisecond),
		WithTLSConfig(tlsCfg),
	)

	start := time.Now()
	addrs, err := res.Resolve(context.Background(), "discord.com")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("staggered race Resolve error: %v", err)
	}
	if elapsed > 600*time.Millisecond {
		t.Fatalf("expected staggered race to finish quickly (<600ms), took %v", elapsed)
	}
	if len(addrs) != 1 || addrs[0].String() != "162.159.137.232" {
		t.Fatalf("unexpected addrs: %v", addrs)
	}
	if res.ActiveProvider() != "healthy-fast" {
		t.Fatalf("ActiveProvider = %q, want healthy-fast", res.ActiveProvider())
	}

	// Second uncached lookup must start with promoted healthy-fast without hitting blocked-slow.
	slowBefore := slowCalls.Load()
	addrs2, err := res.Resolve(context.Background(), "gateway.discord.gg")
	if err != nil {
		t.Fatalf("second Resolve error: %v", err)
	}
	if len(addrs2) != 1 || addrs2[0].String() != "162.159.137.232" {
		t.Fatalf("unexpected addrs2: %v", addrs2)
	}
	if slowCalls.Load() != slowBefore {
		t.Fatalf("expected promoted healthy-fast to resolve without querying blocked-slow (slowCalls=%d -> %d)", slowBefore, slowCalls.Load())
	}
}
