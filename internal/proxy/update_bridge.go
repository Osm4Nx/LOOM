package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"loom/internal/dns"
)

const (
	bridgeMaxRewriteBytes = 16 << 20 // 16 MiB
	bridgeDialTimeout     = 10 * time.Second
)

var bridgeAllowedHosts = map[string]struct{}{
	"updates.discord.com":         {},
	"dl.discordapp.net":           {},
	"stable.dl2.discordapp.net":   {},
	"ptb.dl2.discordapp.net":      {},
	"canary.dl2.discordapp.net":   {},
	"discord.com":                 {},
}

var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Te":                  {},
	"Trailers":            {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

// UpdateBridge is a loopback-only HTTP-to-HTTPS reverse proxy that lets Discord's
// local updater (which forces TLS 1.2 on Windows) fetch manifests and installer
// payloads over verified TLS 1.3 using Loom's active DoH + DPI desync strategy.
type UpdateBridge struct {
	resolver   *dns.Resolver
	strategyFn func() StrategySpec
	logger     *slog.Logger
	customDial func(ctx context.Context, network, addr string) (net.Conn, error)
	tlsConfig  *tls.Config

	mu          sync.Mutex
	listener    net.Listener
	httpServer  *http.Server
	endpointURL string
	wg          sync.WaitGroup

	transport *http.Transport
	client    *http.Client
}

// BridgeOption configures an UpdateBridge.
type BridgeOption func(*UpdateBridge)

// WithBridgeLogger attaches a structured logger to UpdateBridge.
func WithBridgeLogger(l *slog.Logger) BridgeOption {
	return func(b *UpdateBridge) {
		b.logger = l
	}
}

// WithBridgeDialContext overrides upstream TCP dialing (primarily for unit tests).
func WithBridgeDialContext(fn func(ctx context.Context, network, addr string) (net.Conn, error)) BridgeOption {
	return func(b *UpdateBridge) {
		b.customDial = fn
	}
}

// WithBridgeTLSConfig supplies a base TLS configuration (for example custom RootCAs in tests).
// MinVersion=TLS 1.3 and InsecureSkipVerify=false are always enforced regardless of base config.
func WithBridgeTLSConfig(cfg *tls.Config) BridgeOption {
	return func(b *UpdateBridge) {
		b.tlsConfig = cfg
	}
}

// NewUpdateBridge creates a loopback-only TLS 1.3 update bridge using resolver and strategyFn.
func NewUpdateBridge(resolver *dns.Resolver, strategyFn func() StrategySpec, opts ...BridgeOption) *UpdateBridge {
	if strategyFn == nil {
		strategyFn = func() StrategySpec {
			return StrategySpec{Name: "direct_doh", Kind: SplitDirect}
		}
	}
	b := &UpdateBridge{
		resolver:   resolver,
		strategyFn: strategyFn,
	}
	for _, opt := range opts {
		opt(b)
	}

	b.transport = &http.Transport{
		DialTLSContext:     b.dialTLSContext,
		DisableCompression: true,
		ForceAttemptHTTP2:  false,
		MaxIdleConns:       16,
		IdleConnTimeout:    30 * time.Second,
	}
	b.client = &http.Client{
		Transport: b.transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return b
}

// Start binds UpdateBridge to 127.0.0.1:0 and returns its base http://127.0.0.1:<port>/ URL.
func (b *UpdateBridge) Start(ctx context.Context) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}

	srv := &http.Server{
		Handler:           b,
		ReadHeaderTimeout: 10 * time.Second,
	}
	endpoint := "http://" + ln.Addr().String() + "/"

	b.mu.Lock()
	b.listener = ln
	b.httpServer = srv
	b.endpointURL = endpoint
	b.mu.Unlock()

	stop := context.AfterFunc(ctx, func() {
		_ = b.Close()
	})

	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		defer stop()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && b.logger != nil {
			b.logger.Warn("guncelleme koprusu sunucu uyarisi", "err", err)
		}
	}()

	return endpoint, nil
}

// EndpointURL returns the active http://127.0.0.1:<port>/ URL, or "" if not started.
func (b *UpdateBridge) EndpointURL() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.endpointURL
}

// Close shuts down UpdateBridge and closes idle upstream connections.
func (b *UpdateBridge) Close() error {
	b.mu.Lock()
	srv := b.httpServer
	ln := b.listener
	b.httpServer = nil
	b.listener = nil
	b.mu.Unlock()

	var err error
	if srv != nil {
		err = srv.Close()
	} else if ln != nil {
		err = ln.Close()
	}
	b.transport.CloseIdleConnections()
	b.wg.Wait()
	return err
}

func (b *UpdateBridge) dialTLSContext(ctx context.Context, _ string, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
		port = "443"
	}
	if !isBridgeAllowedHost(host) {
		return nil, errors.New("proxy: update bridge host not allowlisted")
	}

	rawConn, err := dialTargetAttempt(ctx, b.resolver, host, port, bridgeDialTimeout, 0, b.customDial)
	if err != nil {
		return nil, err
	}

	wrapped := &desyncClientHelloConn{
		Conn: rawConn,
		spec: b.strategyFn(),
	}

	var cfg *tls.Config
	if b.tlsConfig != nil {
		cfg = b.tlsConfig.Clone()
	} else {
		cfg = &tls.Config{}
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.InsecureSkipVerify = false
	cfg.ServerName = host
	cfg.NextProtos = []string{"http/1.1"}

	tlsConn := tls.Client(wrapped, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return tlsConn, nil
}

type desyncClientHelloConn struct {
	net.Conn
	spec     StrategySpec
	sentOnce bool
}

func (c *desyncClientHelloConn) Write(p []byte) (int, error) {
	if !c.sentOnce && len(p) > TLSHeaderLen && p[0] == TLSRecordHandshake && p[TLSHeaderLen] == TLSHandshakeClientHello {
		c.sentOnce = true
		if err := WriteClientHello(c.Conn, p, c.spec); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	c.sentOnce = true
	return c.Conn.Write(p)
}

// ServeHTTP handles local requests strictly for allowlisted Discord update hosts.
func (b *UpdateBridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect || r.URL.IsAbs() || r.URL.Host != "" {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	targetHost, upstreamPath, ok := resolveBridgeTarget(r.URL.Path)
	if !ok {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	upURL := &url.URL{
		Scheme:   "https",
		Host:     targetHost,
		Path:     upstreamPath,
		RawQuery: r.URL.RawQuery,
	}

	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, upURL.String(), r.Body)
	if err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	copyBridgeHeaders(upReq.Header, r.Header, "Host", "Accept-Encoding")
	upReq.Host = targetHost
	upReq.Header.Set("Accept-Encoding", "identity")

	resp, err := b.client.Do(upReq)
	if err != nil {
		if b.logger != nil {
			b.logger.Warn("guncelleme koprusu upstream hatasi", "host", targetHost, "path", upstreamPath, "err", err)
		}
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	endpoint := b.EndpointURL()
	rewrittenLoc := ""
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if loc := resp.Header.Get("Location"); loc != "" {
			locURL, parseErr := upURL.Parse(loc)
			if parseErr != nil || !isAllowedRedirectURL(locURL) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			rewrittenLoc = rewriteTargetURL(locURL, endpoint)
		}
	}

	copyBridgeHeaders(w.Header(), resp.Header, "Location")
	if rewrittenLoc != "" {
		w.Header().Set("Location", rewrittenLoc)
	}

	if shouldRewriteBridgeBody(resp.Header) {
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, bridgeMaxRewriteBytes+1))
		if readErr != nil {
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
			return
		}
		if len(body) > bridgeMaxRewriteBytes {
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
			return
		}
		rewritten := rewriteBridgeBody(body, endpoint)
		w.Header().Del("Transfer-Encoding")
		w.Header().Set("Content-Length", strconv.Itoa(len(rewritten)))
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(rewritten)
		return
	}

	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func resolveBridgeTarget(reqPath string) (host string, upstreamPath string, ok bool) {
	if strings.HasPrefix(reqPath, "/_host/") {
		rest := strings.TrimPrefix(reqPath, "/_host/")
		hostPart, pathPart, hasSlash := strings.Cut(rest, "/")
		if hostPart == "" || strings.Contains(hostPart, ":") || !isBridgeAllowedHost(hostPart) {
			return "", "", false
		}
		if !hasSlash || pathPart == "" {
			return strings.ToLower(hostPart), "/", true
		}
		return strings.ToLower(hostPart), "/" + pathPart, true
	}
	if reqPath == "" {
		reqPath = "/"
	}
	return "updates.discord.com", reqPath, true
}

func isBridgeAllowedHost(host string) bool {
	_, ok := bridgeAllowedHosts[strings.ToLower(strings.TrimSpace(host))]
	return ok
}

func isAllowedRedirectURL(u *url.URL) bool {
	if u == nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return false
	}
	if port := u.Port(); port != "" && port != "443" && port != "80" {
		return false
	}
	return isBridgeAllowedHost(u.Hostname())
}

func rewriteTargetURL(u *url.URL, endpoint string) string {
	host := strings.ToLower(u.Hostname())
	base := strings.TrimRight(endpoint, "/")
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	var sb strings.Builder
	sb.WriteString(base)
	if host != "updates.discord.com" {
		sb.WriteString("/_host/")
		sb.WriteString(host)
	}
	sb.WriteString(path)
	if u.RawQuery != "" {
		sb.WriteByte('?')
		sb.WriteString(u.RawQuery)
	}
	if u.Fragment != "" {
		sb.WriteByte('#')
		sb.WriteString(u.Fragment)
	}
	return sb.String()
}

func shouldRewriteBridgeBody(h http.Header) bool {
	enc := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding")))
	if enc != "" && enc != "identity" {
		return false
	}
	ct := strings.TrimSpace(h.Get("Content-Type"))
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	mediaType = strings.ToLower(mediaType)
	return mediaType == "application/json" ||
		strings.HasSuffix(mediaType, "+json") ||
		strings.HasPrefix(mediaType, "text/")
}

func rewriteBridgeBody(body []byte, endpoint string) []byte {
	if endpoint == "" || len(body) == 0 {
		return body
	}
	base := strings.TrimRight(endpoint, "/")
	out := body

	// Rewrite updates.discord.com first so it maps cleanly to bridge root.
	out = replaceHostURLBytes(out, "updates.discord.com", base)

	// Rewrite remaining allowlisted hosts to /_host/<host>/.
	for host := range bridgeAllowedHosts {
		if host == "updates.discord.com" {
			continue
		}
		out = replaceHostURLBytes(out, host, base+"/_host/"+host)
	}
	return out
}

func replaceHostURLBytes(data []byte, host, targetBase string) []byte {
	plainOld := []byte("https://" + host + "/")
	plainNew := []byte(targetBase + "/")
	if bytes.Contains(data, plainOld) {
		data = bytes.ReplaceAll(data, plainOld, plainNew)
	}

	escOld := []byte(`https:\/\/` + host + `\/`)
	escNew := []byte(strings.ReplaceAll(targetBase, "/", `\/`) + `\/`)
	if bytes.Contains(data, escOld) {
		data = bytes.ReplaceAll(data, escOld, escNew)
	}
	return data
}

func copyBridgeHeaders(dst, src http.Header, extraSkip ...string) {
	skip := make(map[string]struct{}, len(extraSkip))
	for _, k := range extraSkip {
		skip[http.CanonicalHeaderKey(k)] = struct{}{}
	}
	for k, vals := range src {
		ck := http.CanonicalHeaderKey(k)
		if _, isHop := hopByHopHeaders[ck]; isHop {
			continue
		}
		if _, isExtra := skip[ck]; isExtra {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}
