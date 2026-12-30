package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	dohMediaType        = "application/dns-message"
	defaultTimeout      = 2500 * time.Millisecond
	defaultStaggerDelay = 250 * time.Millisecond
)

// ErrNXDOMAIN indicates the authoritative/DoH resolver returned NXDOMAIN.
var ErrNXDOMAIN = errors.New("dns: domain does not exist")

// Provider describes a bootstrap-IP DoH endpoint that never uses system DNS.
type Provider struct {
	Name        string
	BootstrapIP string
	Port        string
	Host        string
	Path        string
}

// DefaultProviders returns bootstrap-IP DoH endpoints across Cloudflare, Google,
// Quad9, and AdGuard so blocked/throttled IPs (e.g. 1.1.1.1 on some ISPs) never stall lookups.
func DefaultProviders() []Provider {
	return []Provider{
		{
			Name:        "cloudflare-primary",
			BootstrapIP: "1.1.1.1",
			Port:        "443",
			Host:        "cloudflare-dns.com",
			Path:        "/dns-query",
		},
		{
			Name:        "cloudflare-secondary",
			BootstrapIP: "1.0.0.1",
			Port:        "443",
			Host:        "cloudflare-dns.com",
			Path:        "/dns-query",
		},
		{
			Name:        "google-primary",
			BootstrapIP: "8.8.8.8",
			Port:        "443",
			Host:        "dns.google",
			Path:        "/dns-query",
		},
		{
			Name:        "google-secondary",
			BootstrapIP: "8.8.4.4",
			Port:        "443",
			Host:        "dns.google",
			Path:        "/dns-query",
		},
		{
			Name:        "quad9",
			BootstrapIP: "9.9.9.9",
			Port:        "443",
			Host:        "dns.quad9.net",
			Path:        "/dns-query",
		},
		{
			Name:        "adguard",
			BootstrapIP: "94.140.14.14",
			Port:        "443",
			Host:        "dns.adguard-dns.com",
			Path:        "/dns-query",
		},
	}
}

type providerClient struct {
	provider Provider
	client   *http.Client
	endpoint string
}

// Resolver resolves hostnames using RFC 8484 DoH over bootstrap IP addresses,
// completely bypassing the Windows system DNS resolver.
type Resolver struct {
	providers    []*providerClient
	cache        *ttlCache
	flight       *flightGroup
	timeout      time.Duration
	staggerDelay time.Duration

	mu             sync.RWMutex
	activeProvider string
}

// Option configures a Resolver.
type Option func(*resolverConfig)

type resolverConfig struct {
	providers    []Provider
	timeout      time.Duration
	staggerDelay time.Duration
	tlsConfig    *tls.Config
	clock        func() time.Time
}

// WithProviders overrides the default DoH provider list.
func WithProviders(providers []Provider) Option {
	return func(c *resolverConfig) {
		c.providers = providers
	}
}

// WithTimeout sets the per-provider DoH lookup timeout.
func WithTimeout(d time.Duration) Option {
	return func(c *resolverConfig) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// WithStaggerDelay sets the delay between starting subsequent DoH providers in a race.
func WithStaggerDelay(d time.Duration) Option {
	return func(c *resolverConfig) {
		if d >= 0 {
			c.staggerDelay = d
		}
	}
}

// WithTLSConfig sets a base TLS configuration (primarily for local test servers).
func WithTLSConfig(cfg *tls.Config) Option {
	return func(c *resolverConfig) {
		c.tlsConfig = cfg
	}
}

// WithClock overrides the clock used by the TTL cache (for testing).
func WithClock(now func() time.Time) Option {
	return func(c *resolverConfig) {
		c.clock = now
	}
}

// NewResolver constructs an IPv4-first DoH Resolver with staggered racing, TTL caching,
// and request coalescing.
func NewResolver(opts ...Option) *Resolver {
	cfg := resolverConfig{
		providers:    DefaultProviders(),
		timeout:      defaultTimeout,
		staggerDelay: defaultStaggerDelay,
		clock:        time.Now,
	}
	for _, opt := range opts {
		opt(&cfg)
	}

	clients := make([]*providerClient, 0, len(cfg.providers))
	for _, p := range cfg.providers {
		if p.Port == "" {
			p.Port = "443"
		}
		if p.Path == "" {
			p.Path = "/dns-query"
		}
		if !strings.HasPrefix(p.Path, "/") {
			p.Path = "/" + p.Path
		}

		bootstrapAddr := net.JoinHostPort(p.BootstrapIP, p.Port)
		dialer := &net.Dialer{
			Timeout:   cfg.timeout,
			KeepAlive: 30 * time.Second,
		}

		var tlsCfg *tls.Config
		if cfg.tlsConfig != nil {
			tlsCfg = cfg.tlsConfig.Clone()
		} else {
			tlsCfg = &tls.Config{
				MinVersion: tls.VersionTLS12,
			}
		}
		if p.Host != "" && tlsCfg.ServerName == "" {
			tlsCfg.ServerName = p.Host
		}
		tlsCfg.NextProtos = []string{"h2", "http/1.1"}

		tr := &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				// Always dial the pinned bootstrap IP so system DNS is never consulted.
				return dialer.DialContext(ctx, "tcp", bootstrapAddr)
			},
			TLSClientConfig:     tlsCfg,
			TLSHandshakeTimeout: cfg.timeout,
			MaxIdleConns:        16,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     90 * time.Second,
			ForceAttemptHTTP2:   true,
		}

		hostPart := p.Host
		if hostPart == "" {
			hostPart = p.BootstrapIP
		}
		endpoint := fmt.Sprintf("https://%s%s", net.JoinHostPort(hostPart, p.Port), p.Path)

		clients = append(clients, &providerClient{
			provider: p,
			client:   &http.Client{Transport: tr},
			endpoint: endpoint,
		})
	}

	return &Resolver{
		providers:    clients,
		cache:        newTTLCache(cfg.clock),
		flight:       newFlightGroup(),
		timeout:      cfg.timeout,
		staggerDelay: cfg.staggerDelay,
	}
}

// ActiveProvider returns the name of the last DoH provider that succeeded.
func (r *Resolver) ActiveProvider() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.activeProvider
}

func (r *Resolver) setActiveProvider(name string) {
	r.mu.Lock()
	r.activeProvider = name
	r.mu.Unlock()
}

func (r *Resolver) orderedProviders() []*providerClient {
	active := r.ActiveProvider()
	if active == "" || len(r.providers) <= 1 {
		return r.providers
	}

	ordered := make([]*providerClient, 0, len(r.providers))
	for _, pc := range r.providers {
		if pc.provider.Name == active {
			ordered = append(ordered, pc)
			break
		}
	}
	for _, pc := range r.providers {
		if pc.provider.Name != active {
			ordered = append(ordered, pc)
		}
	}
	return ordered
}

// Resolve resolves host to IP addresses (IPv4 A records prioritized, AAAA fallback).
// IP literals are returned immediately without network calls.
func (r *Resolver) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return nil, errInvalidDomain
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}

	if addrs, ok := r.cache.get(host); ok {
		return addrs, nil
	}

	if len(r.providers) == 0 {
		return nil, errors.New("dns: no DoH providers configured")
	}

	type result struct {
		addrs []netip.Addr
		err   error
	}
	resCh := make(chan result, 1)

	go func() {
		addrs, err := r.flight.do(host, func() ([]netip.Addr, error) {
			if cached, ok := r.cache.get(host); ok {
				return cached, nil
			}
			totalBudget := max(
				r.timeout+time.Duration(len(r.providers))*r.staggerDelay+time.Second,
				6*time.Second,
			)
			lookupCtx, cancel := context.WithTimeout(context.Background(), totalBudget)
			defer cancel()
			return r.resolveUncached(lookupCtx, host)
		})
		resCh <- result{addrs: addrs, err: err}
	}()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-resCh:
		return res.addrs, res.err
	}
}

func (r *Resolver) resolveUncached(ctx context.Context, host string) ([]netip.Addr, error) {
	providers := r.orderedProviders()
	if len(providers) == 0 {
		return nil, errors.New("dns: no DoH providers configured")
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	type raceResult struct {
		provider string
		addrs    []netip.Addr
		ttl      uint32
		err      error
	}

	resCh := make(chan raceResult, len(providers))
	launch := func(pc *providerClient) {
		go func() {
			pCtx, pCancel := context.WithTimeout(raceCtx, r.timeout)
			defer pCancel()
			addrs, ttl, err := r.lookupProvider(pCtx, pc, host)
			resCh <- raceResult{
				provider: pc.provider.Name,
				addrs:    addrs,
				ttl:      ttl,
				err:      err,
			}
		}()
	}

	inFlight := 0
	nextIdx := 0

	var timer *time.Timer
	var timerCh <-chan time.Time
	resetTimer := func() {
		if nextIdx >= len(providers) {
			timerCh = nil
			return
		}
		if r.staggerDelay <= 0 {
			for nextIdx < len(providers) {
				launch(providers[nextIdx])
				nextIdx++
				inFlight++
			}
			timerCh = nil
			return
		}
		if timer == nil {
			timer = time.NewTimer(r.staggerDelay)
		} else {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(r.staggerDelay)
		}
		timerCh = timer.C
	}

	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	// Launch first provider immediately, then stagger remaining providers.
	launch(providers[nextIdx])
	nextIdx++
	inFlight++
	resetTimer()

	var errs []error
	for inFlight > 0 || nextIdx < len(providers) {
		select {
		case res := <-resCh:
			inFlight--
			if res.err == nil && len(res.addrs) > 0 {
				r.cache.set(host, res.addrs, res.ttl)
				r.setActiveProvider(res.provider)
				raceCancel()
				return res.addrs, nil
			}
			if errors.Is(res.err, ErrNXDOMAIN) {
				raceCancel()
				return nil, ErrNXDOMAIN
			}
			if res.err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", res.provider, res.err))
			}
			// If a provider failed fast, start the next one immediately rather than waiting.
			if nextIdx < len(providers) {
				launch(providers[nextIdx])
				nextIdx++
				inFlight++
				resetTimer()
			}

		case <-timerCh:
			if nextIdx < len(providers) {
				launch(providers[nextIdx])
				nextIdx++
				inFlight++
				resetTimer()
			} else {
				timerCh = nil
			}

		case <-ctx.Done():
			raceCancel()
			return nil, ctx.Err()
		}
	}

	if len(errs) == 0 {
		return nil, fmt.Errorf("dns: no addresses found for %s", host)
	}
	return nil, errors.Join(errs...)
}

func (r *Resolver) lookupProvider(ctx context.Context, pc *providerClient, host string) ([]netip.Addr, uint32, error) {
	// IPv4-first: query TypeA before falling back to TypeAAAA.
	addrs, ttl, rcode, err := r.exchangeType(ctx, pc, host, TypeA)
	if err != nil {
		return nil, 0, err
	}
	if rcode == RcodeNameError {
		return nil, 0, ErrNXDOMAIN
	}
	if rcode != RcodeSuccess {
		return nil, 0, fmt.Errorf("unexpected rcode %d", rcode)
	}
	if len(addrs) > 0 {
		return addrs, ttl, nil
	}

	// No A records: attempt AAAA fallback.
	addrs6, ttl6, rcode6, err6 := r.exchangeType(ctx, pc, host, TypeAAAA)
	if err6 != nil {
		return nil, 0, err6
	}
	if rcode6 == RcodeNameError {
		return nil, 0, ErrNXDOMAIN
	}
	if rcode6 != RcodeSuccess {
		return nil, 0, fmt.Errorf("unexpected rcode %d", rcode6)
	}
	if len(addrs6) == 0 {
		return nil, 0, fmt.Errorf("no A/AAAA records for %s", host)
	}
	return addrs6, ttl6, nil
}

func (r *Resolver) exchangeType(ctx context.Context, pc *providerClient, host string, qtype uint16) ([]netip.Addr, uint32, uint8, error) {
	query, err := buildQuery(host, qtype)
	if err != nil {
		return nil, 0, 0, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, pc.endpoint, bytes.NewReader(query))
	if err != nil {
		return nil, 0, 0, err
	}
	req.Header.Set("Content-Type", dohMediaType)
	req.Header.Set("Accept", dohMediaType)

	resp, err := pc.client.Do(req)
	if err != nil {
		return nil, 0, 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, 0, 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, 0, fmt.Errorf("http status %d", resp.StatusCode)
	}

	return parseResponse(body)
}
