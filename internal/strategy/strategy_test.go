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
	"testing"
	"time"

	"loom/internal/dns"
	"loom/internal/proxy"
)

func TestDefaultStrategiesOrder(t *testing.T) {
	list := DefaultStrategies()
	if len(list) != 10 {
		t.Fatalf("expected 10 strategies, got %d", len(list))
	}
	seen := make(map[string]bool)
	for _, s := range list {
		if seen[s.Name] {
			t.Fatalf("duplicate strategy name %q", s.Name)
		}
		seen[s.Name] = true
	}
	for _, required := range []string{"tlsrec_1byte_sni_tcp", "tlsrec_pos1_tcp_split", "tlsrec_multi_small"} {
		if !seen[required] {
			t.Fatalf("missing required strategy %q", required)
		}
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
			"tlsrec_1byte_sni_tcp",
			"tlsrec_pos1_tcp_split",
			"tlsrec_multi_small",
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

func TestManagerDualProbeRejectsStrategyWhenUpdatesFails(t *testing.T) {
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
		}),
	}
	go func() { _ = gwSrv.Serve(gwLn) }()
	defer gwSrv.Close()
	_, gwPort, _ := net.SplitHostPort(gwLn.Addr().String())

	// Listener that drops connections immediately after receiving ClientHello to simulate DPI RST.
	rstLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rstLn.Close()
	go func() {
		for {
			c, err := rstLn.Accept()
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

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var pxy *proxy.Server
	pxy = proxy.NewServer(
		dns.NewResolver(),
		DefaultStrategies()[0],
		proxy.WithDialContext(func(dctx context.Context, network, addr string) (net.Conn, error) {
			// Weak first strategy passes discord.com, but gets RST on updates.discord.com.
			if pxy.Strategy().Name == "tlsrec_sni_mid" && strings.HasPrefix(addr, "updates.discord.com:") {
				return (&net.Dialer{}).DialContext(dctx, "tcp", rstLn.Addr().String())
			}
			return (&net.Dialer{}).DialContext(dctx, "tcp", gwLn.Addr().String())
		}),
	)
	proxyAddr, err := pxy.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer pxy.Close()

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	mgr := NewManager(
		nil,
		pxy,
		proxyAddr,
		WithConfigPath(cfgPath),
		WithProbeURL("https://discord.com:"+gwPort+"/api/v10/gateway"),
		WithSecondaryProbeURL("https://updates.discord.com:"+gwPort+"/"),
		WithTLSConfig(&tls.Config{RootCAs: gwPool, MinVersion: tls.VersionTLS12}),
	)

	res, err := mgr.Select(ctx)
	if err != nil {
		t.Fatalf("Manager.Select error: %v", err)
	}
	if res.Strategy.Name != "tlsrec_sni_plus_tcp" {
		t.Fatalf("expected weak strategy rejected and tlsrec_sni_plus_tcp selected, got %q", res.Strategy.Name)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LastStrategy != "tlsrec_sni_plus_tcp" {
		t.Fatalf("persisted LastStrategy = %q, want tlsrec_sni_plus_tcp", cfg.LastStrategy)
	}
}
