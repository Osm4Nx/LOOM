package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"loom/internal/dns"
)

const defaultHandshakeTimeout = 10 * time.Second

// Server is a loopback-only HTTP CONNECT proxy that applies DPI desync exclusively
// to Discord domains.
type Server struct {
	resolver         *dns.Resolver
	allowlist        *Allowlist
	strategy         atomic.Pointer[StrategySpec]
	handshakeTimeout time.Duration
	customDial       func(ctx context.Context, network, addr string) (net.Conn, error)
	logger           *slog.Logger

	mu       sync.Mutex
	listener net.Listener
	wg       sync.WaitGroup

	errMu          sync.Mutex
	lastConnReason string
	lastConnErr    error

	totalConns  atomic.Int64
	totalErrors atomic.Int64

	warnMu       sync.Mutex
	warnEnabled  bool
	warnInterval time.Duration
	warnLast     map[string]time.Time
}

// Option configures a proxy Server.
type Option func(*Server)

// WithAllowlist overrides the default Discord domain allowlist.
func WithAllowlist(a *Allowlist) Option {
	return func(s *Server) {
		if a != nil {
			s.allowlist = a
		}
	}
}

// WithHandshakeTimeout sets the timeout for reading the initial CONNECT and ClientHello.
// Zero timeouts are ignored; once ClientHello is handled, relay deadlines are always cleared.
func WithHandshakeTimeout(d time.Duration) Option {
	return func(s *Server) {
		if d > 0 {
			s.handshakeTimeout = d
		}
	}
}

// WithDialContext overrides target dialing (primarily for unit tests).
func WithDialContext(fn func(ctx context.Context, network, addr string) (net.Conn, error)) Option {
	return func(s *Server) {
		s.customDial = fn
	}
}

// WithLogger attaches a logger for bounded startup Discord connection error diagnostics.
func WithLogger(l *slog.Logger) Option {
	return func(s *Server) {
		s.logger = l
	}
}

// NewServer constructs an HTTP CONNECT proxy Server with the given resolver and initial strategy.
func NewServer(resolver *dns.Resolver, spec StrategySpec, opts ...Option) *Server {
	s := &Server{
		resolver:         resolver,
		allowlist:        NewAllowlist(nil),
		handshakeTimeout: defaultHandshakeTimeout,
	}
	s.SetStrategy(spec)
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// EnableStartupErrorLog activates rate-limited WARN logging per unique (host, reason)
// so connection diagnostics never spam loom.log while still capturing late updater failures.
func (s *Server) EnableStartupErrorLog(window time.Duration, _ int) {
	if window <= 0 {
		window = 60 * time.Second
	}
	s.warnMu.Lock()
	s.warnEnabled = true
	s.warnInterval = window
	s.warnLast = make(map[string]time.Time)
	s.warnMu.Unlock()
}

// Stats returns cumulative CONNECT connection count and error count observed by the proxy.
func (s *Server) Stats() (conns int64, errs int64) {
	return s.totalConns.Load(), s.totalErrors.Load()
}

func (s *Server) logRateLimitedWarn(reason, host string, err error) {
	if s.logger == nil {
		return
	}

	now := time.Now()
	s.warnMu.Lock()
	enabled := s.warnEnabled
	interval := s.warnInterval
	if interval <= 0 {
		interval = 60 * time.Second
	}
	if !enabled {
		s.warnMu.Unlock()
		return
	}
	if s.warnLast == nil {
		s.warnLast = make(map[string]time.Time)
	}
	key := host + "|" + reason
	if last, ok := s.warnLast[key]; ok && now.Sub(last) < interval {
		s.warnMu.Unlock()
		return
	}
	if len(s.warnLast) >= 128 {
		for k, ts := range s.warnLast {
			if now.Sub(ts) >= interval {
				delete(s.warnLast, k)
			}
		}
		if len(s.warnLast) >= 128 {
			s.warnLast = make(map[string]time.Time)
		}
	}
	s.warnLast[key] = now
	s.warnMu.Unlock()

	if err != nil {
		s.logger.Warn("proxy baglanti uyarisi",
			"reason", reason,
			"host", host,
			"err", err,
		)
		return
	}
	s.logger.Warn("proxy baglanti uyarisi",
		"reason", reason,
		"host", host,
	)
}

// SetStrategy atomically updates the active DPI desync strategy for new connections.
func (s *Server) SetStrategy(spec StrategySpec) {
	cp := spec
	s.strategy.Store(&cp)
}

// Strategy returns the currently active DPI desync strategy.
func (s *Server) Strategy() StrategySpec {
	if p := s.strategy.Load(); p != nil {
		return *p
	}
	return StrategySpec{Name: "direct_doh", Kind: SplitDirect}
}

// ClearLastConnectError resets the recorded CONNECT-stage diagnostic error.
func (s *Server) ClearLastConnectError() {
	s.errMu.Lock()
	s.lastConnReason = ""
	s.lastConnErr = nil
	s.errMu.Unlock()
}

// LastConnectError returns the most recent CONNECT-stage failure reason ("doh_err" or "dial_err")
// and underlying error, if any.
func (s *Server) LastConnectError() (string, error) {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.lastConnReason, s.lastConnErr
}

func (s *Server) recordConnectError(err error) {
	reason := "dial_err"
	if errors.Is(err, ErrDoH) {
		reason = "doh_err"
	}
	s.errMu.Lock()
	s.lastConnReason = reason
	s.lastConnErr = err
	s.errMu.Unlock()
}

// Start binds to 127.0.0.1:0, returns the bound host:port, and serves until ctx is cancelled or Close is called.
func (s *Server) Start(ctx context.Context) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("proxy: listen loopback: %w", err)
	}

	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()

	stop := context.AfterFunc(ctx, func() {
		_ = ln.Close()
	})

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer stop()
		s.acceptLoop(ctx, ln)
	}()

	return ln.Addr().String(), nil
}

// Close stops accepting new connections and waits for active handlers to exit.
func (s *Server) Close() error {
	s.mu.Lock()
	ln := s.listener
	s.mu.Unlock()
	var err error
	if ln != nil {
		err = ln.Close()
	}
	s.wg.Wait()
	return err
}

func (s *Server) acceptLoop(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			continue
		}

		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(ctx, c)
		}(conn)
	}
}

func (s *Server) handleConn(ctx context.Context, rawConn net.Conn) {
	defer rawConn.Close()
	configureTCPConn(rawConn)

	conn := NewBufferedConn(rawConn)
	_ = conn.SetReadDeadline(time.Now().Add(s.handshakeTimeout))

	req, err := http.ReadRequest(conn.Reader())
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	if req.Method != http.MethodConnect {
		_ = writeAll(conn, []byte("HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n"))
		return
	}

	host, port, err := splitTargetHostPort(req.Host)
	if err != nil {
		_ = writeAll(conn, []byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"))
		return
	}

	s.totalConns.Add(1)
	isDiscord := s.allowlist.Match(host)
	if !isDiscord {
		s.logRateLimitedWarn("allowlist_bypass", host, nil)
	}

	dialCtx, cancel := context.WithTimeout(ctx, s.handshakeTimeout)
	remote, err := dialTarget(dialCtx, s.resolver, host, port, s.handshakeTimeout, s.customDial)
	cancel()
	if err != nil {
		s.totalErrors.Add(1)
		s.recordConnectError(err)
		reason := "connect_dial"
		if errors.Is(err, ErrDoH) {
			reason = "connect_doh"
		}
		s.logRateLimitedWarn(reason, host, err)
		_ = writeAll(conn, []byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
		return
	}
	defer remote.Close()

	if err := writeAll(conn, []byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		s.totalErrors.Add(1)
		return
	}

	if isDiscord {
		_ = conn.SetReadDeadline(time.Now().Add(s.handshakeTimeout))
		initial, isClientHello, err := ReadInitialRecord(conn)
		_ = conn.SetReadDeadline(time.Time{})
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.totalErrors.Add(1)
				s.logRateLimitedWarn("tls_read", host, err)
			}
			return
		}

		if len(initial) > 0 {
			if isClientHello {
				if err := WriteClientHello(remote, initial, s.Strategy()); err != nil {
					s.totalErrors.Add(1)
					s.logRateLimitedWarn("tls_write", host, err)
					return
				}
			} else {
				if err := writeAll(remote, initial); err != nil {
					s.totalErrors.Add(1)
					s.logRateLimitedWarn("tls_write", host, err)
					return
				}
			}
		}
	}

	if err := Relay(conn, remote); err != nil && isDiscord {
		s.totalErrors.Add(1)
		s.logRateLimitedWarn("tls_relay", host, err)
	}
}

func splitTargetHostPort(target string) (host, port string, err error) {
	if h, p, splitErr := net.SplitHostPort(target); splitErr == nil {
		if h == "" || p == "" {
			return "", "", errors.New("empty host or port")
		}
		return h, p, nil
	}
	if target == "" {
		return "", "", errors.New("empty target")
	}
	return target, "443", nil
}
