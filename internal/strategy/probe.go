package strategy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"loom/internal/dns"
	"loom/internal/proxy"
	"loom/internal/version"
)

const (
	DefaultProbeURL          = "https://discord.com/api/v10/gateway"
	DefaultSecondaryProbeURL = "https://updates.discord.com"
	defaultProbeTimeout      = 6 * time.Second
)

var (
	// ErrAllStrategiesFailed indicates every candidate DPI bypass strategy failed verification.
	ErrAllStrategiesFailed = errors.New("strategy: all DPI bypass strategies failed")
	// ErrDoHFailed indicates all DoH resolvers failed during pre-probe warm-up.
	ErrDoHFailed = errors.New("doh_failed")
)

// ProbeResult captures the outcome of testing a single strategy against Discord's endpoints.
type ProbeResult struct {
	Strategy     proxy.StrategySpec
	Latency      time.Duration
	StatusCode   int
	GatewayURL   string
	Stage        string
	Reason       string
	TLS12Blocked bool
	Err          error
}

// WarmUpResult summarizes the pre-probe DNS warm-up.
type WarmUpResult struct {
	Host     string
	Provider string
	Addrs    []netip.Addr
	Latency  time.Duration
}

// Manager coordinates DNS warm-up, strategy probing, fast-path startup verification, and atomic persistence.
type Manager struct {
	resolver          *dns.Resolver
	server            *proxy.Server
	proxyAddr         string
	strategies        []proxy.StrategySpec
	configPath        string
	probeURL          string
	secondaryProbeURL string
	probeTimeout      time.Duration
	tlsConfig         *tls.Config
	logger            *slog.Logger
	clock             func() time.Time
	probeFn           func(ctx context.Context, spec proxy.StrategySpec) ProbeResult
	persistMu         sync.Mutex
}

// Option configures a strategy Manager.
type Option func(*Manager)

// WithStrategies overrides the default 10-step strategy ladder.
func WithStrategies(list []proxy.StrategySpec) Option {
	return func(m *Manager) {
		if len(list) > 0 {
			m.strategies = list
		}
	}
}

// WithConfigPath overrides the config persistence path.
func WithConfigPath(path string) Option {
	return func(m *Manager) {
		m.configPath = path
	}
}

// WithProbeURL overrides the gateway probe URL.
func WithProbeURL(rawURL string) Option {
	return func(m *Manager) {
		if rawURL != "" {
			m.probeURL = rawURL
		}
	}
}

// WithSecondaryProbeURL overrides the secondary updater probe URL (pass "" to disable).
func WithSecondaryProbeURL(rawURL string) Option {
	return func(m *Manager) {
		m.secondaryProbeURL = rawURL
	}
}

// WithProbeTimeout sets the per-strategy verification timeout.
func WithProbeTimeout(d time.Duration) Option {
	return func(m *Manager) {
		if d > 0 {
			m.probeTimeout = d
		}
	}
}

// WithTLSConfig sets an optional TLS config for the HTTP probe client (for testing).
func WithTLSConfig(cfg *tls.Config) Option {
	return func(m *Manager) {
		m.tlsConfig = cfg
	}
}

// WithLogger attaches a structured logger for DNS warm-up and per-strategy failure diagnostics.
func WithLogger(l *slog.Logger) Option {
	return func(m *Manager) {
		if l != nil {
			m.logger = l
		}
	}
}

// WithClock overrides time.Now (for testing).
func WithClock(now func() time.Time) Option {
	return func(m *Manager) {
		if now != nil {
			m.clock = now
		}
	}
}

// WithProbeFunc overrides the HTTP probe implementation (for deterministic unit tests).
func WithProbeFunc(fn func(ctx context.Context, spec proxy.StrategySpec) ProbeResult) Option {
	return func(m *Manager) {
		m.probeFn = fn
	}
}

// NewManager constructs a Manager bound to an active proxy server and its loopback address.
func NewManager(resolver *dns.Resolver, server *proxy.Server, proxyAddr string, opts ...Option) *Manager {
	cfgPath, _ := DefaultConfigPath()
	m := &Manager{
		resolver:          resolver,
		server:            server,
		proxyAddr:         proxyAddr,
		strategies:        DefaultStrategies(),
		configPath:        cfgPath,
		probeURL:          DefaultProbeURL,
		secondaryProbeURL: DefaultSecondaryProbeURL,
		probeTimeout:      defaultProbeTimeout,
		logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		clock:             time.Now,
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// Strategies returns a copy of the configured strategy ladder.
func (m *Manager) Strategies() []proxy.StrategySpec {
	out := make([]proxy.StrategySpec, len(m.strategies))
	copy(out, m.strategies)
	return out
}

// PromoteStrategy applies a runtime-escalated strategy to the proxy server and persists it.
func (m *Manager) PromoteStrategy(spec proxy.StrategySpec) error {
	if m.server != nil {
		m.server.SetStrategy(spec)
	}
	return m.persist(spec.Name)
}

// WarmUpDNS resolves the probe host via DoH before strategy scanning so probe timeouts
// measure TLS/DPI behavior exclusively rather than stalled DNS queries.
func (m *Manager) WarmUpDNS(ctx context.Context) (WarmUpResult, error) {
	if m.resolver == nil {
		return WarmUpResult{}, nil
	}
	host := "discord.com"
	if u, err := url.Parse(m.probeURL); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}

	start := m.clock()
	addrs, err := m.resolver.Resolve(ctx, host)
	latency := m.clock().Sub(start)
	if err != nil {
		m.logger.Error("dns on-isitma basarisiz",
			"reason", "doh_failed",
			"host", host,
			"latency_ms", latency.Milliseconds(),
			"err", err,
		)
		return WarmUpResult{}, fmt.Errorf("%w: %v", ErrDoHFailed, err)
	}

	ips := make([]string, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.String())
	}
	provider := m.resolver.ActiveProvider()
	m.logger.Info("dns on-isitma basarili",
		"host", host,
		"provider", provider,
		"ips", strings.Join(ips, ","),
		"latency_ms", latency.Milliseconds(),
	)

	if m.secondaryProbeURL != "" {
		if secU, parseErr := url.Parse(m.secondaryProbeURL); parseErr == nil && secU.Hostname() != "" && !strings.EqualFold(secU.Hostname(), host) {
			if _, secErr := m.resolver.Resolve(ctx, secU.Hostname()); secErr != nil {
				m.logger.Warn("ikincil dns on-isitma uyarisi", "host", secU.Hostname(), "err", secErr)
			}
		}
	}

	return WarmUpResult{
		Host:     host,
		Provider: provider,
		Addrs:    addrs,
		Latency:  latency,
	}, nil
}

// Probe tests spec by switching the local proxy to spec and querying Discord's gateway endpoint.
func (m *Manager) Probe(ctx context.Context, spec proxy.StrategySpec) ProbeResult {
	if m.probeFn != nil {
		return m.probeFn(ctx, spec)
	}

	start := m.clock()
	res := ProbeResult{Strategy: spec}

	if m.server == nil || m.proxyAddr == "" {
		res.Reason = "dial_err"
		res.Err = errors.New("strategy: proxy server is not initialized")
		res.Latency = m.clock().Sub(start)
		return res
	}

	m.server.ClearLastConnectError()
	m.server.SetStrategy(spec)

	proxyURL, err := url.Parse("http://" + m.proxyAddr)
	if err != nil {
		res.Reason = "dial_err"
		res.Err = fmt.Errorf("invalid proxy addr: %w", err)
		res.Latency = m.clock().Sub(start)
		return res
	}

	tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		TLSClientConfig:   buildPQProbeTLSConfig(m.tlsConfig),
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   m.probeTimeout,
	}

	reqCtx, cancel := context.WithTimeout(ctx, m.probeTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, m.probeURL, nil)
	if err != nil {
		res.Stage = "gateway"
		res.Reason = "http_err"
		res.Err = err
		res.Latency = m.clock().Sub(start)
		return res
	}
	req.Header.Set("User-Agent", version.UserAgent())
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	res.Latency = m.clock().Sub(start)
	if err != nil {
		res.Stage = "gateway"
		res.Reason = classifyProbeError(err, m.server)
		res.Err = err
		m.logger.Warn("strateji basarisiz",
			"strategy", spec.Name,
			"stage", res.Stage,
			"reason", res.Reason,
			"latency_ms", res.Latency.Milliseconds(),
			"err", err,
		)
		return res
	}
	defer resp.Body.Close()
	res.StatusCode = resp.StatusCode

	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if err == nil {
		_, err = io.Copy(io.Discard, resp.Body)
	}
	if err != nil {
		res.Stage = "gateway"
		res.Reason = classifyProbeError(err, m.server)
		res.Err = err
		m.logger.Warn("strateji basarisiz",
			"strategy", spec.Name,
			"stage", res.Stage,
			"reason", res.Reason,
			"latency_ms", res.Latency.Milliseconds(),
			"err", err,
		)
		return res
	}
	if resp.StatusCode != http.StatusOK {
		res.Stage = "gateway"
		res.Reason = "http_err"
		res.Err = fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
		m.logger.Warn("strateji basarisiz",
			"strategy", spec.Name,
			"stage", res.Stage,
			"reason", res.Reason,
			"status", resp.StatusCode,
			"latency_ms", res.Latency.Milliseconds(),
		)
		return res
	}

	var payload struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		res.Stage = "gateway"
		res.Reason = "http_err"
		res.Err = fmt.Errorf("invalid gateway JSON: %w", err)
		m.logger.Warn("strateji basarisiz",
			"strategy", spec.Name,
			"stage", res.Stage,
			"reason", res.Reason,
			"latency_ms", res.Latency.Milliseconds(),
			"err", err,
		)
		return res
	}
	if !strings.HasPrefix(payload.URL, "wss://") {
		res.Stage = "gateway"
		res.Reason = "http_err"
		res.Err = fmt.Errorf("unexpected gateway url %q", payload.URL)
		m.logger.Warn("strateji basarisiz",
			"strategy", spec.Name,
			"stage", res.Stage,
			"reason", res.Reason,
			"latency_ms", res.Latency.Milliseconds(),
			"err", res.Err,
		)
		return res
	}

	if m.secondaryProbeURL != "" {
		secChecks := []struct {
			stage  string
			tlsCfg *tls.Config
		}{
			{stage: "updates_classic", tlsCfg: buildClassicProbeTLSConfig(m.tlsConfig)},
			{stage: "updates_pq", tlsCfg: buildPQProbeTLSConfig(m.tlsConfig)},
		}
		for _, chk := range secChecks {
			reason, secErr := m.probeSecondary(ctx, proxyURL, chk.stage, chk.tlsCfg)
			if secErr != nil {
				res.Stage = chk.stage
				res.Reason = reason
				res.Err = secErr
				res.Latency = m.clock().Sub(start)
				m.logger.Warn("ikincil strateji probu basarisiz",
					"strategy", spec.Name,
					"stage", chk.stage,
					"target", m.secondaryProbeURL,
					"reason", res.Reason,
					"latency_ms", res.Latency.Milliseconds(),
					"err", res.Err,
				)
				return res
			}
		}

		tls13Latency := m.clock().Sub(start)
		if _, tls12Err := m.probeSecondary(ctx, proxyURL, "updates_tls12", buildTLS12ProbeTLSConfig(m.tlsConfig)); tls12Err != nil {
			res.TLS12Blocked = true
			m.logger.Info("ikincil TLS 1.2 yetenek testi basarisiz",
				"strategy", spec.Name,
				"stage", "updates_tls12",
				"target", m.secondaryProbeURL,
				"err", tls12Err,
			)
		}
		res.GatewayURL = payload.URL
		res.Latency = tls13Latency
		return res
	}

	res.GatewayURL = payload.URL
	res.Latency = m.clock().Sub(start)
	return res
}

func (m *Manager) probeSecondary(ctx context.Context, proxyURL *url.URL, stage string, tlsCfg *tls.Config) (string, error) {
	m.server.ClearLastConnectError()

	tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		TLSClientConfig:   tlsCfg,
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   m.probeTimeout,
	}

	secCtx, secCancel := context.WithTimeout(ctx, m.probeTimeout)
	defer secCancel()

	secReq, secReqErr := http.NewRequestWithContext(secCtx, http.MethodGet, m.secondaryProbeURL, nil)
	if secReqErr != nil {
		return "http_err", secReqErr
	}
	secReq.Header.Set("User-Agent", version.UserAgent())

	secResp, secErr := client.Do(secReq)
	if secErr != nil {
		return classifyProbeError(secErr, m.server), fmt.Errorf("secondary probe (%s) %s: %w", stage, m.secondaryProbeURL, secErr)
	}
	_, copyErr := io.Copy(io.Discard, secResp.Body)
	_ = secResp.Body.Close()
	if copyErr != nil {
		return classifyProbeError(copyErr, m.server), fmt.Errorf("secondary probe (%s) %s body: %w", stage, m.secondaryProbeURL, copyErr)
	}
	if secResp.StatusCode >= http.StatusInternalServerError {
		return "http_err", fmt.Errorf("secondary probe (%s) %s HTTP %d", stage, m.secondaryProbeURL, secResp.StatusCode)
	}
	return "", nil
}

// buildTLS12ProbeTLSConfig forces TLS 1.2 only (matching Discord.exe's updater handshake
// where the server certificate is sent in plaintext and inspected by ISP DPI).
func buildTLS12ProbeTLSConfig(base *tls.Config) *tls.Config {
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{}
	}
	cfg.MinVersion = tls.VersionTLS12
	cfg.MaxVersion = tls.VersionTLS12
	cfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	return cfg
}

// buildClassicProbeTLSConfig forces a small (<512B) non-PQ X25519 ClientHello,
// matching Discord's built-in updater behavior.
func buildClassicProbeTLSConfig(base *tls.Config) *tls.Config {
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	cfg.CurvePreferences = []tls.CurveID{tls.X25519}
	return cfg
}

// buildPQProbeTLSConfig enforces Post-Quantum X25519MLKEM768 key share curves so probe
// ClientHello packets exceed ~1500 bytes, matching Chromium/Discord DPI behavior.
func buildPQProbeTLSConfig(base *tls.Config) *tls.Config {
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	cfg.CurvePreferences = []tls.CurveID{
		tls.X25519MLKEM768,
		tls.X25519,
		tls.CurveP256,
	}
	return cfg
}

// Select warms up DoH, checks the cached strategy first, falls back through the ladder,
// applies the winner to the proxy, and persists it atomically to config.json.
func (m *Manager) Select(ctx context.Context) (ProbeResult, error) {
	if m.resolver != nil && m.probeFn == nil {
		if _, err := m.WarmUpDNS(ctx); err != nil {
			return ProbeResult{}, err
		}
	}

	var errs []error
	var rejected []string
	testedCached := ""

	finishWinner := func(winner ProbeResult) ProbeResult {
		if m.server != nil {
			m.server.SetStrategy(winner.Strategy)
		}
		_ = m.persist(winner.Strategy.Name)
		if winner.TLS12Blocked {
			m.logger.Info("TLS 1.2 sunucu sertifikasi DPI engeli tespit edildi, yerel TLS 1.3 guncelleme koprusu etkinlestirilecek",
				"strategy", winner.Strategy.Name,
			)
		}
		if len(rejected) > 0 {
			m.logger.Info("strateji probu ozeti",
				"selected", winner.Strategy.Name,
				"rejected", strings.Join(rejected, ","),
			)
		}
		return winner
	}

	handleTLS13Pass := func(res ProbeResult) (ProbeResult, bool) {
		if !res.TLS12Blocked {
			return finishWinner(res), true
		}

		best := res
		altName := "tcp_split2_tlsrec_sni"
		if res.Strategy.Name == "tcp_split2_tlsrec_sni" {
			if testedCached == "tcp_split2_tlsrec_sni" {
				altName = "tlsrec_sni_mid"
			} else {
				altName = ""
			}
		}
		if altName != "" && altName != testedCached && altName != res.Strategy.Name {
			if altSpec, ok := FindByName(altName, m.strategies); ok && ctx.Err() == nil {
				res2 := m.Probe(ctx, altSpec)
				if res2.Err == nil {
					if !res2.TLS12Blocked {
						return finishWinner(res2), true
					}
					if res2.Latency < best.Latency {
						best = res2
					}
				} else {
					rejected = append(rejected, formatRejected(altSpec.Name, res2))
					errs = append(errs, fmt.Errorf("%s (%s): %w", altSpec.Name, res2.Reason, res2.Err))
				}
			}
		}

		return finishWinner(best), true
	}

	if m.configPath != "" {
		if cfg, err := LoadConfig(m.configPath); err == nil && cfg.LastStrategy != "" {
			if spec, ok := FindByName(cfg.LastStrategy, m.strategies); ok {
				testedCached = spec.Name
				res := m.Probe(ctx, spec)
				if res.Err == nil {
					if winner, done := handleTLS13Pass(res); done {
						return winner, nil
					}
				}
				rejected = append(rejected, formatRejected(spec.Name, res))
				errs = append(errs, fmt.Errorf("%s (cached, %s): %w", spec.Name, res.Reason, res.Err))
			}
		}
	}

	for _, spec := range m.strategies {
		if ctx.Err() != nil {
			return ProbeResult{}, ctx.Err()
		}
		if spec.Name == testedCached {
			continue
		}
		res := m.Probe(ctx, spec)
		if res.Err == nil {
			if winner, done := handleTLS13Pass(res); done {
				return winner, nil
			}
		}
		rejected = append(rejected, formatRejected(spec.Name, res))
		errs = append(errs, fmt.Errorf("%s (%s): %w", spec.Name, res.Reason, res.Err))
	}

	if len(rejected) > 0 {
		m.logger.Info("strateji probu ozeti",
			"selected", "",
			"rejected", strings.Join(rejected, ","),
		)
	}
	return ProbeResult{}, fmt.Errorf("%w: %w", ErrAllStrategiesFailed, errors.Join(errs...))
}

func formatRejected(name string, res ProbeResult) string {
	switch {
	case res.Stage != "" && res.Reason != "":
		return fmt.Sprintf("%s:%s/%s", name, res.Stage, res.Reason)
	case res.Reason != "":
		return fmt.Sprintf("%s:%s", name, res.Reason)
	default:
		return name
	}
}

func (m *Manager) persist(strategyName string) error {
	if m.configPath == "" {
		return nil
	}
	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	provider := ""
	if m.resolver != nil {
		provider = m.resolver.ActiveProvider()
	}
	now := m.clock().UTC()
	return UpdateConfigAtomic(m.configPath, func(cfg *Config) {
		cfg.Version = CurrentConfigVersion
		cfg.LastStrategy = strategyName
		cfg.LastVerifiedAt = now
		cfg.DoHProvider = provider
	})
}

func classifyProbeError(err error, srv *proxy.Server) string {
	if srv != nil {
		if reason, _ := srv.LastConnectError(); reason != "" {
			return reason
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "tls_timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "tls_timeout"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) {
		return "tls_reset"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "wsarecv"),
		strings.Contains(msg, "connection reset"),
		strings.Contains(msg, "forcibly closed"),
		strings.Contains(msg, "eof"),
		strings.Contains(msg, "tls:"):
		return "tls_reset"
	case strings.Contains(msg, "timeout"),
		strings.Contains(msg, "deadline exceeded"):
		return "tls_timeout"
	case strings.Contains(msg, "bad gateway"):
		return "dial_err"
	default:
		return "tls_reset"
	}
}
