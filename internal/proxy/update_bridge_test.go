package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"loom/internal/dns"
)

func TestUpdateBridgeAllowlistTLS13RewriteAndBinary(t *testing.T) {
	cert, pool := generateSelfSignedCert(t, "updates.discord.com", "stable.dl2.discordapp.net")

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	binaryPayload := make([]byte, 4096)
	for i := range binaryPayload {
		binaryPayload[i] = byte((i*31 + 7) & 0xFF)
	}

	var (
		mu              sync.Mutex
		sawHost         string
		sawTLSVersion   uint16
		sawAcceptEnc    string
		sawRequestPaths []string
	)

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			sawHost = r.Host
			if r.TLS != nil {
				sawTLSVersion = r.TLS.Version
			}
			sawAcceptEnc = r.Header.Get("Accept-Encoding")
			sawRequestPaths = append(sawRequestPaths, r.Host+r.URL.RequestURI())
			mu.Unlock()

			switch r.URL.Path {
			case "/api/updates/stable":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"url":"https://updates.discord.com/distro/app/stable/win/x64/1.0.9/full.nupkg","mirror":"https://stable.dl2.discordapp.net/distro/1.0.9/full.nupkg"}`))
			case "/redirect-ok":
				w.Header().Set("Location", "https://stable.dl2.discordapp.net/distro/next?v=1")
				w.WriteHeader(http.StatusFound)
			case "/redirect-evil":
				w.Header().Set("Location", "https://evil.example.com/malware.exe")
				w.WriteHeader(http.StatusFound)
			case "/distro/1.0.9/full.nupkg":
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(binaryPayload)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	targetAddr := ln.Addr().String()
	bridge := NewUpdateBridge(
		dns.NewResolver(),
		func() StrategySpec {
			return StrategySpec{Name: "tcp_split2_tlsrec_sni", Kind: SplitTLSRecSNIPlus1, SeparateTCP: true, TCPSplitPos: 2}
		},
		WithBridgeTLSConfig(&tls.Config{RootCAs: pool}),
		WithBridgeDialContext(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", targetAddr)
		}),
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	endpoint, err := bridge.Start(ctx)
	if err != nil {
		t.Fatalf("UpdateBridge.Start error: %v", err)
	}
	defer bridge.Close()

	noRedirectClient := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	t.Run("rejects_non_allowlisted_host_and_open_proxy", func(t *testing.T) {
		resp, err := noRedirectClient.Get(endpoint + "_host/evil.example.com/test")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for disallowed _host, got %d", resp.StatusCode)
		}

		c, err := net.DialTimeout("tcp", strings.TrimPrefix(strings.TrimSuffix(endpoint, "/"), "http://"), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = c.Write([]byte("GET http://evil.example.com/secret HTTP/1.1\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n"))
		rawResp, _ := io.ReadAll(c)
		if !strings.Contains(string(rawResp), "403") {
			t.Fatalf("expected 403 for absolute URI open-proxy request, got:\n%s", string(rawResp))
		}
	})

	t.Run("enforces_tls13_and_rewrites_json_urls", func(t *testing.T) {
		resp, err := noRedirectClient.Get(endpoint + "api/updates/stable?platform=win")
		if err != nil {
			t.Fatalf("bridge JSON GET error: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		mu.Lock()
		gotHost := sawHost
		gotTLS := sawTLSVersion
		gotEnc := sawAcceptEnc
		mu.Unlock()

		if gotHost != "updates.discord.com" {
			t.Fatalf("upstream Host = %q, want updates.discord.com", gotHost)
		}
		if gotTLS != tls.VersionTLS13 {
			t.Fatalf("upstream TLS version = 0x%x, want TLS 1.3 (0x%x)", gotTLS, tls.VersionTLS13)
		}
		if gotEnc != "identity" {
			t.Fatalf("upstream Accept-Encoding = %q, want identity", gotEnc)
		}

		wantPrimary := endpoint + "distro/app/stable/win/x64/1.0.9/full.nupkg"
		wantMirror := endpoint + "_host/stable.dl2.discordapp.net/distro/1.0.9/full.nupkg"
		if !strings.Contains(string(body), wantPrimary) {
			t.Fatalf("rewritten JSON missing %q:\n%s", wantPrimary, string(body))
		}
		if !strings.Contains(string(body), wantMirror) {
			t.Fatalf("rewritten JSON missing %q:\n%s", wantMirror, string(body))
		}
		if strings.Contains(string(body), "https://updates.discord.com/") || strings.Contains(string(body), "https://stable.dl2.discordapp.net/") {
			t.Fatalf("unrewritten https Discord URL remained in JSON:\n%s", string(body))
		}
	})

	t.Run("rewrites_allowed_redirect_and_blocks_disallowed_redirect", func(t *testing.T) {
		resp, err := noRedirectClient.Get(endpoint + "redirect-ok")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("status = %d, want 302", resp.StatusCode)
		}
		wantLoc := endpoint + "_host/stable.dl2.discordapp.net/distro/next?v=1"
		if gotLoc := resp.Header.Get("Location"); gotLoc != wantLoc {
			t.Fatalf("Location = %q, want %q", gotLoc, wantLoc)
		}

		resp2, err := noRedirectClient.Get(endpoint + "redirect-evil")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for redirect to evil host, got %d", resp2.StatusCode)
		}
	})

	t.Run("streams_binary_payload_byte_for_byte", func(t *testing.T) {
		resp, err := noRedirectClient.Get(endpoint + "_host/stable.dl2.discordapp.net/distro/1.0.9/full.nupkg")
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if !bytes.Equal(got, binaryPayload) {
			t.Fatalf("binary payload corrupted: got %d bytes, want %d", len(got), len(binaryPayload))
		}
	})
}
