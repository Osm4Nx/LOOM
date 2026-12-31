package strategy

import (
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
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"loom/internal/dns"
	"loom/internal/proxy"
)

func TestDefaultStrategiesOrder(t *testing.T) {
	list := DefaultStrategies()
	if len(list) != 15 {
		t.Fatalf("expected 15 strategies, got %d", len(list))
	}
	seen := make(map[string]proxy.StrategySpec)
	for _, s := range list {
		if _, dup := seen[s.Name]; dup {
			t.Fatalf("duplicate strategy name %q", s.Name)
		}
		seen[s.Name] = s
	}
	for _, required := range []string{
		"tcp_split2_tlsrec_sni",
		"tcp_split3_tlsrec_sni",
		"tcp_split2_raw",
		"tcp_split1_tlsrec_sni",
		"tlsrec_1byte_sni_tcp",
		"tlsrec_pos1_tcp_split",
		"tlsrec_multi_small",
		"tlsrec_sni_chop_tcp",
	} {
		if _, ok := seen[required]; !ok {
			t.Fatalf("missing required strategy %q", required)
		}
	}
	wantEarly := []struct {
		name string
		pos  int
	}{
		{"tcp_split2_tlsrec_sni", 2},
		{"tcp_split3_tlsrec_sni", 3},
		{"tcp_split2_raw", 2},
		{"tcp_split1_tlsrec_sni", 1},
	}
	for i, w := range wantEarly {
		got := list[i+1]
		if got.Name != w.name || got.TCPSplitPos != w.pos || !got.SeparateTCP || got.InterDelay != 4*time.Millisecond {
			t.Fatalf("ladder[%d] = %+v, want name=%s TCPSplitPos=%d SeparateTCP=true InterDelay=4ms", i+1, got, w.name, w.pos)
		}
	}
	chop := seen["tlsrec_sni_chop_tcp"]
	if !chop.SeparateTCP || chop.InterDelay < 3*time.Millisecond || chop.InterDelay > 8*time.Millisecond {
		t.Fatalf("unexpected tlsrec_sni_chop_tcp config: %+v", chop)
	}
	if list[0].Name != "tlsrec_sni_mid" || list[len(list)-1].Name != "direct_doh" {
		t.Fatalf("unexpected ladder bounds: first=%q last=%q", list[0].Name, list[len(list)-1].Name)
	}
}

func TestWarmUpDNSAndDiagnosticReasons(t *testing.T) {
	t.Run("warmup_logs_success_and_failure", func(t *testing.T) {
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

		dohSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q, _ := io.ReadAll(r.Body)
			resp := make([]byte, len(q))
			copy(resp, q)
			resp[2] = 0x81
			resp[3] = 0x80
			binary.BigEndian.PutUint16(resp[6:8], 1)
			resp = append(resp, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 162, 159, 137, 232)
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(resp)
		}))
		defer dohSrv.Close()

		dohHost, dohPort, _ := net.SplitHostPort(dohSrv.Listener.Addr().String())
		dohTr := dohSrv.Client().Transport.(*http.Transport)

		okRes := dns.NewResolver(
			dns.WithProviders([]dns.Provider{{Name: "google-primary", BootstrapIP: dohHost, Port: dohPort, Host: "127.0.0.1"}}),
			dns.WithTLSConfig(dohTr.TLSClientConfig),
		)
		mgr := NewManager(okRes, nil, "", WithLogger(logger))
		warm, err := mgr.WarmUpDNS(context.Background())
		if err != nil {
			t.Fatalf("WarmUpDNS error: %v", err)
		}
		if warm.Provider != "google-primary" || len(warm.Addrs) != 1 || warm.Addrs[0].String() != "162.159.137.232" {
			t.Fatalf("unexpected warm result: %+v", warm)
		}
		if !strings.Contains(logBuf.String(), "google-primary") || !strings.Contains(logBuf.String(), "162.159.137.232") {
			t.Fatalf("expected warm-up log details, got %s", logBuf.String())
		}

		// Failing DoH warm-up logs doh_failed and stops Select early.
		logBuf.Reset()
		badRes := dns.NewResolver(
			dns.WithProviders([]dns.Provider{{Name: "dead-doh", BootstrapIP: "127.0.0.1", Port: "1", Host: "127.0.0.1"}}),
			dns.WithTimeout(150*time.Millisecond),
		)
		badMgr := NewManager(badRes, nil, "", WithLogger(logger), WithConfigPath(filepath.Join(t.TempDir(), "c.json")))
		_, err = badMgr.Select(context.Background())
		if !errors.Is(err, ErrDoHFailed) {
			t.Fatalf("expected ErrDoHFailed, got %v", err)
		}
		if !strings.Contains(logBuf.String(), "doh_failed") {
			t.Fatalf("expected doh_failed in log, got %s", logBuf.String())
		}
	})

	t.Run("classify_probe_errors", func(t *testing.T) {
		if got := classifyProbeError(context.DeadlineExceeded, nil); got != "tls_timeout" {
			t.Fatalf("DeadlineExceeded -> %q, want tls_timeout", got)
		}
		if got := classifyProbeError(io.EOF, nil); got != "tls_reset" {
			t.Fatalf("EOF -> %q, want tls_reset", got)
		}
	})
}

func TestConfigAtomicSaveAndLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Loom", "config.json")

	want := &Config{
		Version:        CurrentConfigVersion,
		LastStrategy:   "tlsrec_sni_mid",
		LastVerifiedAt: time.Date(2026, 12, 20, 20, 0, 0, 0, time.UTC),
		DoHProvider:    "cloudflare-primary",
	}
	if err := SaveConfigAtomic(path, want); err != nil {
		t.Fatalf("SaveConfigAtomic error: %v", err)
	}

	got, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig error: %v", err)
	}
	if got.LastStrategy != want.LastStrategy || got.DoHProvider != want.DoHProvider || !got.LastVerifiedAt.Equal(want.LastVerifiedAt) {
		t.Fatalf("config mismatch: got=%+v want=%+v", got, want)
	}

	// Verify overwrite leaves no temp files behind.
	want.LastStrategy = "tcp_split_1byte"
	if err := SaveConfigAtomic(path, want); err != nil {
		t.Fatalf("SaveConfigAtomic overwrite error: %v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "config.json" {
		t.Fatalf("unexpected files in config dir: %v", entries)
	}
}

func TestManagerFastPathAndFallback(t *testing.T) {
	t.Run("fast_path_hit", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "config.json")
		_ = SaveConfigAtomic(cfgPath, &Config{LastStrategy: "tcp_split_1byte"})

		var probed []string
		mgr := NewManager(nil, nil, "",
			WithConfigPath(cfgPath),
			WithProbeFunc(func(ctx context.Context, spec proxy.StrategySpec) ProbeResult {
				probed = append(probed, spec.Name)
				return ProbeResult{Strategy: spec, StatusCode: http.StatusOK, GatewayURL: "wss://gateway.discord.gg"}
			}),
		)

		res, err := mgr.Select(context.Background())
		if err != nil {
			t.Fatalf("Select error: %v", err)
		}
		if res.Strategy.Name != "tcp_split_1byte" {
			t.Fatalf("selected %q, want tcp_split_1byte", res.Strategy.Name)
		}
		if len(probed) != 1 || probed[0] != "tcp_split_1byte" {
			t.Fatalf("expected single fast-path probe, got %v", probed)
		}
	})

	t.Run("fallback_skips_failed_cached_and_persists_winner", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "config.json")
		_ = SaveConfigAtomic(cfgPath, &Config{LastStrategy: "tlsrec_sni_plus_tcp"})

		var probed []string
		mgr := NewManager(nil, nil, "",
			WithConfigPath(cfgPath),
			WithProbeFunc(func(ctx context.Context, spec proxy.StrategySpec) ProbeResult {
				probed = append(probed, spec.Name)
				if spec.Name == "tcp_split_sni_mid" {
					return ProbeResult{Strategy: spec, StatusCode: http.StatusOK, GatewayURL: "wss://gateway.discord.gg"}
				}
				return ProbeResult{Strategy: spec, Err: errors.New("rst")}
			}),
		)

		res, err := mgr.Select(context.Background())
		if err != nil {
			t.Fatalf("Select error: %v", err)
		}
		if res.Strategy.Name != "tcp_split_sni_mid" {
			t.Fatalf("selected %q, want tcp_split_sni_mid", res.Strategy.Name)
		}
		// Should probe cached first ("tlsrec_sni_plus_tcp"), then ladder up to "tcp_split_sni_mid" skipping cached.
		wantOrder := []string{
			"tlsrec_sni_plus_tcp",
			"tlsrec_sni_mid",
			"tcp_split2_tlsrec_sni",
			"tcp_split3_tlsrec_sni",
			"tcp_split2_raw",
			"tcp_split1_tlsrec_sni",
			"tlsrec_1byte_sni_tcp",
			"tlsrec_pos1_tcp_split",
			"tlsrec_multi_small",
			"tlsrec_sni_chop_tcp",
			"tcp_split_sni_mid",
		}
		if len(probed) != len(wantOrder) {
			t.Fatalf("probed = %v, want %v", probed, wantOrder)
		}
		for i := range wantOrder {
			if probed[i] != wantOrder[i] {
				t.Fatalf("probed[%d] = %q, want %q (all=%v)", i, probed[i], wantOrder[i], probed)
			}
		}

		cfg, err := LoadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.LastStrategy != "tcp_split_sni_mid" {
			t.Fatalf("persisted LastStrategy = %q, want tcp_split_sni_mid", cfg.LastStrategy)
		}
	})

	t.Run("all_fail_preserves_existing_config", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "config.json")
		_ = SaveConfigAtomic(cfgPath, &Config{LastStrategy: "tlsrec_sni_mid"})

		mgr := NewManager(nil, nil, "",
			WithConfigPath(cfgPath),
			WithProbeFunc(func(ctx context.Context, spec proxy.StrategySpec) ProbeResult {
				return ProbeResult{Strategy: spec, Err: errors.New("blocked")}
			}),
		)

		_, err := mgr.Select(context.Background())
		if !errors.Is(err, ErrAllStrategiesFailed) {
			t.Fatalf("expected ErrAllStrategiesFailed, got %v", err)
		}

		cfg, err := LoadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.LastStrategy != "tlsrec_sni_mid" {
			t.Fatalf("existing config was overwritten: %+v", cfg)
		}
	})

	t.Run("persist_preserves_updater_fields", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "config.json")
		disabled := false
		checkedAt := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		if err := SaveConfigAtomic(cfgPath, &Config{
			Version:         CurrentConfigVersion,
			LastStrategy:    "tlsrec_sni_mid",
			AutoUpdate:      &disabled,
			LastUpdateCheck: checkedAt,
			SkippedVersion:  "1.2.0",
		}); err != nil {
			t.Fatal(err)
		}

		mgr := NewManager(nil, nil, "",
			WithConfigPath(cfgPath),
			WithProbeFunc(func(ctx context.Context, spec proxy.StrategySpec) ProbeResult {
				return ProbeResult{Strategy: spec, StatusCode: http.StatusOK, GatewayURL: "wss://gateway.discord.gg"}
			}),
		)
		if _, err := mgr.Select(context.Background()); err != nil {
			t.Fatalf("Select error: %v", err)
		}

		got, err := LoadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if got.IsAutoUpdateEnabled() {
			t.Fatalf("expected AutoUpdate=false to be preserved")
		}
		if !got.LastUpdateCheck.Equal(checkedAt) {
			t.Fatalf("LastUpdateCheck = %v, want %v", got.LastUpdateCheck, checkedAt)
		}
		if got.SkippedVersion != "1.2.0" {
			t.Fatalf("SkippedVersion = %q, want 1.2.0", got.SkippedVersion)
		}
	})
}

func generateCertForHosts(t *testing.T, hosts ...string) (tls.Certificate, *x509.CertPool) {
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

func TestManagerEndToEndWithMockDoHAndGateway(t *testing.T) {
	// 1. Mock Discord gateway + updates TLS server for discord.com and updates.discord.com.
	cert, gwPool := generateCertForHosts(t, "discord.com", "updates.discord.com")
	gwLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gwLn.Close()

	gwSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v10/gateway" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"url":"wss://gateway.discord.gg"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}),
	}
	go func() { _ = gwSrv.Serve(gwLn) }()
	defer gwSrv.Close()

	_, gwPort, _ := net.SplitHostPort(gwLn.Addr().String())

	// 2. Mock DoH server resolving queried hosts -> 127.0.0.1.
	dohSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		resp := make([]byte, len(q))
		copy(resp, q)
		resp[2] = 0x81
		resp[3] = 0x80
		binary.BigEndian.PutUint16(resp[6:8], 1)
		resp = append(resp, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 127, 0, 0, 1)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	dohHost, dohPort, _ := net.SplitHostPort(dohSrv.Listener.Addr().String())
	dohTr := dohSrv.Client().Transport.(*http.Transport)

	resolver := dns.NewResolver(
		dns.WithProviders([]dns.Provider{{
			Name:        "local-doh",
			BootstrapIP: dohHost,
			Port:        dohPort,
			Host:        "127.0.0.1",
		}}),
		dns.WithTLSConfig(dohTr.TLSClientConfig),
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pxy := proxy.NewServer(resolver, DefaultStrategies()[0])
	proxyAddr, err := pxy.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer pxy.Close()

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	mgr := NewManager(
		resolver,
		pxy,
		proxyAddr,
		WithConfigPath(cfgPath),
		WithProbeURL("https://discord.com:"+gwPort+"/api/v10/gateway"),
		WithSecondaryProbeURL("https://updates.discord.com:"+gwPort+"/"),
		WithTLSConfig(&tls.Config{RootCAs: gwPool, MinVersion: tls.VersionTLS12}),
	)

	res, err := mgr.Select(ctx)
	if err != nil {
		t.Fatalf("Manager.Select e2e error: %v", err)
	}
	if res.GatewayURL != "wss://gateway.discord.gg" || res.StatusCode != http.StatusOK {
		t.Fatalf("unexpected probe result: %+v", res)
	}

	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LastStrategy != "tlsrec_sni_mid" || cfg.DoHProvider != "local-doh" {
		t.Fatalf("unexpected persisted config: %+v", cfg)
	}
}

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestManagerDualSizeProbeRejectsClassicRSTAndSelectsNext(t *testing.T) {
	cert, gwPool := generateCertForHosts(t, "discord.com", "updates.discord.com")
	gwLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gwLn.Close()

	gwSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v10/gateway" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"url":"wss://gateway.discord.gg"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("updates-ok"))
		}),
	}
	go func() { _ = gwSrv.Serve(gwLn) }()
	defer gwSrv.Close()
	_, gwPort, _ := net.SplitHostPort(gwLn.Addr().String())

	// DPI-simulator listener: inspects ClientHello handshake length at bytes 6..8.
	// On weak strategy ("tlsrec_sni_mid"), small classic ClientHello (< 512B) receives TCP RST,
	// whereas large PQ ClientHello (>= 512B) is relayed normally.
	var (
		sawClassicRejected atomic.Int32
		sawClassicPassed   atomic.Int32
		sawPQSeen          atomic.Int32
	)
	var pxy *proxy.Server

	dpiLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dpiLn.Close()

	go func() {
		for {
			c, err := dpiLn.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				var head [9]byte
				if _, err := io.ReadFull(client, head[:]); err != nil {
					return
				}
				hsLen := (int(head[6]) << 16) | (int(head[7]) << 8) | int(head[8])
				totalCHLen := 5 + 4 + hsLen

				stratName := pxy.Strategy().Name
				if totalCHLen < 512 && stratName == "tlsrec_sni_mid" {
					sawClassicRejected.Add(1)
					if tc, ok := client.(*net.TCPConn); ok {
						_ = tc.SetLinger(0)
					}
					return
				}

				if totalCHLen < 512 {
					sawClassicPassed.Add(1)
				} else {
					sawPQSeen.Add(1)
				}

				up, err := net.DialTimeout("tcp", gwLn.Addr().String(), 2*time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				if _, err := up.Write(head[:]); err != nil {
					return
				}
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(up, client)
					if cw, ok := up.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
				}()
				go func() {
					defer wg.Done()
					_, _ = io.Copy(client, up)
					if cw, ok := client.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
				}()
				wg.Wait()
			}(c)
		}
	}()

	pxy = proxy.NewServer(
		dns.NewResolver(),
		DefaultStrategies()[0],
		proxy.WithDialContext(func(dctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(dctx, "tcp", dpiLn.Addr().String())
		}),
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr, err := pxy.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer pxy.Close()

	var logBuf syncLogBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	mgr := NewManager(
		nil,
		pxy,
		proxyAddr,
		WithConfigPath(cfgPath),
		WithLogger(logger),
		WithProbeURL("https://discord.com:"+gwPort+"/api/v10/gateway"),
		WithSecondaryProbeURL("https://updates.discord.com:"+gwPort+"/"),
		WithTLSConfig(&tls.Config{RootCAs: gwPool, MinVersion: tls.VersionTLS12}),
	)

	res, err := mgr.Select(ctx)
	if err != nil {
		t.Fatalf("Manager.Select error: %v", err)
	}
	if res.Strategy.Name != "tcp_split2_tlsrec_sni" {
		t.Fatalf("selected %q, want tcp_split2_tlsrec_sni", res.Strategy.Name)
	}
	if sawClassicRejected.Load() < 1 {
		t.Fatalf("expected classic ClientHello to be rejected on tlsrec_sni_mid")
	}
	if sawClassicPassed.Load() < 1 {
		t.Fatalf("expected classic ClientHello to pass on tcp_split2_tlsrec_sni")
	}
	if sawPQSeen.Load() < 2 {
		t.Fatalf("expected PQ ClientHello on gateway/updates probes, got %d", sawPQSeen.Load())
	}

	logs := logBuf.String()
	if !strings.Contains(logs, "strateji probu ozeti") || !strings.Contains(logs, "rejected=") || !strings.Contains(logs, "tlsrec_sni_mid") {
		t.Fatalf("expected rejected summary INFO log, got:\n%s", logs)
	}

	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LastStrategy != "tcp_split2_tlsrec_sni" {
		t.Fatalf("persisted LastStrategy = %q, want tcp_split2_tlsrec_sni", cfg.LastStrategy)
	}
}

func TestManagerTLS12ProbeRejects1400ByteRSTAndSelectsTCPSplit2(t *testing.T) {
	cert, gwPool := generateCertForHosts(t, "discord.com", "updates.discord.com")
	gwLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gwLn.Close()

	gwSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v10/gateway" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"url":"wss://gateway.discord.gg"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("U"), 2048))
		}),
	}
	go func() { _ = gwSrv.Serve(gwLn) }()
	defer gwSrv.Close()
	_, gwPort, _ := net.SplitHostPort(gwLn.Addr().String())

	var (
		sawTLS13Pass atomic.Int32
		sawTLS12RST  atomic.Int32
		sawTLS12Pass atomic.Int32
	)
	var pxy *proxy.Server

	dpiLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dpiLn.Close()

	go func() {
		for {
			c, err := dpiLn.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				up, err := net.DialTimeout("tcp", gwLn.Addr().String(), 2*time.Second)
				if err != nil {
					return
				}
				defer up.Close()

				stratName := pxy.Strategy().Name

				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(up, client)
					if cw, ok := up.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
				}()
				go func() {
					defer wg.Done()
					buf := make([]byte, 4096)
					var seen []byte
					var total int
					seenPlainCert := false
					for {
						n, rErr := up.Read(buf)
						if n > 0 {
							chunk := buf[:n]
							if len(seen) < 8192 {
								seen = append(seen, chunk...)
								if bytes.Contains(seen, []byte("updates.discord.com")) {
									seenPlainCert = true
								}
							}
							if stratName == "tlsrec_sni_mid" && seenPlainCert && total+n >= 1400 {
								rem := max(0, 1400-total)
								if rem > 0 {
									_, _ = client.Write(chunk[:rem])
								}
								sawTLS12RST.Add(1)
								if tc, ok := client.(*net.TCPConn); ok {
									_ = tc.SetLinger(0)
								}
								_ = client.Close()
								_ = up.Close()
								return
							}
							if _, wErr := client.Write(chunk); wErr != nil {
								return
							}
							total += n
						}
						if rErr != nil {
							if seenPlainCert {
								sawTLS12Pass.Add(1)
							} else {
								sawTLS13Pass.Add(1)
							}
							if cw, ok := client.(interface{ CloseWrite() error }); ok {
								_ = cw.CloseWrite()
							}
							return
						}
					}
				}()
				wg.Wait()
			}(c)
		}
	}()

	pxy = proxy.NewServer(
		dns.NewResolver(),
		DefaultStrategies()[0],
		proxy.WithDialContext(func(dctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(dctx, "tcp", dpiLn.Addr().String())
		}),
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr, err := pxy.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer pxy.Close()

	var logBuf syncLogBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	mgr := NewManager(
		nil,
		pxy,
		proxyAddr,
		WithConfigPath(cfgPath),
		WithLogger(logger),
		WithProbeURL("https://discord.com:"+gwPort+"/api/v10/gateway"),
		WithSecondaryProbeURL("https://updates.discord.com:"+gwPort+"/"),
		WithTLSConfig(&tls.Config{RootCAs: gwPool, MinVersion: tls.VersionTLS12}),
	)

	res, err := mgr.Select(ctx)
	if err != nil {
		t.Fatalf("Manager.Select error: %v", err)
	}
	if res.Strategy.Name != "tcp_split2_tlsrec_sni" {
		t.Fatalf("selected %q, want tcp_split2_tlsrec_sni", res.Strategy.Name)
	}
	if res.TLS12Blocked {
		t.Fatal("expected TLS12Blocked=false when tcp_split2_tlsrec_sni passes TLS 1.2")
	}
	if sawTLS13Pass.Load() < 1 {
		t.Fatalf("expected TLS 1.3 probe to pass on tlsrec_sni_mid")
	}
	if sawTLS12RST.Load() < 1 {
		t.Fatalf("expected TLS 1.2 probe to trigger 1400-byte RST on tlsrec_sni_mid")
	}
	if sawTLS12Pass.Load() < 1 {
		t.Fatalf("expected TLS 1.2 probe to succeed on tcp_split2_tlsrec_sni")
	}

	logs := logBuf.String()
	if !strings.Contains(logs, "updates_tls12") {
		t.Fatalf("expected updates_tls12 diagnostic log, got:\n%s", logs)
	}

	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LastStrategy != "tcp_split2_tlsrec_sni" {
		t.Fatalf("persisted LastStrategy = %q, want tcp_split2_tlsrec_sni", cfg.LastStrategy)
	}
}

func TestManagerTLS12BlockedSelectsWorkingTLS13WithFlag(t *testing.T) {
	cert, gwPool := generateCertForHosts(t, "discord.com", "updates.discord.com")
	gwLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gwLn.Close()

	gwSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v10/gateway" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"url":"wss://gateway.discord.gg"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("V"), 2048))
		}),
	}
	go func() { _ = gwSrv.Serve(gwLn) }()
	defer gwSrv.Close()
	_, gwPort, _ := net.SplitHostPort(gwLn.Addr().String())

	// Simulate Vodafone DPI: ALL strategies pass TLS 1.3, ALL strategies fail TLS 1.2 plaintext cert.
	var sawTLS12RST atomic.Int32
	dpiLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dpiLn.Close()

	go func() {
		for {
			c, err := dpiLn.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				up, err := net.DialTimeout("tcp", gwLn.Addr().String(), 2*time.Second)
				if err != nil {
					return
				}
				defer up.Close()

				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(up, client)
					if cw, ok := up.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
				}()
				go func() {
					defer wg.Done()
					buf := make([]byte, 4096)
					var seen []byte
					var total int
					seenPlainCert := false
					for {
						n, rErr := up.Read(buf)
						if n > 0 {
							chunk := buf[:n]
							if len(seen) < 8192 {
								seen = append(seen, chunk...)
								if bytes.Contains(seen, []byte("updates.discord.com")) {
									seenPlainCert = true
								}
							}
							if seenPlainCert && total+n >= 1400 {
								rem := max(0, 1400-total)
								if rem > 0 {
									_, _ = client.Write(chunk[:rem])
								}
								sawTLS12RST.Add(1)
								if tc, ok := client.(*net.TCPConn); ok {
									_ = tc.SetLinger(0)
								}
								_ = client.Close()
								_ = up.Close()
								return
							}
							if _, wErr := client.Write(chunk); wErr != nil {
								return
							}
							total += n
						}
						if rErr != nil {
							if cw, ok := client.(interface{ CloseWrite() error }); ok {
								_ = cw.CloseWrite()
							}
							return
						}
					}
				}()
				wg.Wait()
			}(c)
		}
	}()

	pxy := proxy.NewServer(
		dns.NewResolver(),
		DefaultStrategies()[0],
		proxy.WithDialContext(func(dctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(dctx, "tcp", dpiLn.Addr().String())
		}),
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr, err := pxy.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer pxy.Close()

	var logBuf syncLogBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	mgr := NewManager(
		nil,
		pxy,
		proxyAddr,
		WithConfigPath(cfgPath),
		WithLogger(logger),
		WithProbeURL("https://discord.com:"+gwPort+"/api/v10/gateway"),
		WithSecondaryProbeURL("https://updates.discord.com:"+gwPort+"/"),
		WithTLSConfig(&tls.Config{RootCAs: gwPool, MinVersion: tls.VersionTLS12}),
	)

	res, err := mgr.Select(ctx)
	if err != nil {
		t.Fatalf("expected TLS 1.3 fallback success when TLS 1.2 is blocked, got err: %v", err)
	}
	if !res.TLS12Blocked {
		t.Fatal("expected TLS12Blocked=true")
	}
	if res.Strategy.Name != "tlsrec_sni_mid" && res.Strategy.Name != "tcp_split2_tlsrec_sni" {
		t.Fatalf("unexpected selected strategy %q (expected one of first 2 TLS 1.3 candidates)", res.Strategy.Name)
	}
	if sawTLS12RST.Load() != 2 {
		t.Fatalf("expected exactly 2 TLS 1.2 capability probes before stopping, got %d", sawTLS12RST.Load())
	}

	logs := logBuf.String()
	if !strings.Contains(logs, "TLS 1.2 sunucu sertifikasi DPI engeli tespit edildi, yerel TLS 1.3 guncelleme koprusu etkinlestirilecek") {
		t.Fatalf("expected TLS 1.2 bridge activation log, got:\n%s", logs)
	}

	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LastStrategy != res.Strategy.Name {
		t.Fatalf("persisted LastStrategy = %q, want %q", cfg.LastStrategy, res.Strategy.Name)
	}
}
