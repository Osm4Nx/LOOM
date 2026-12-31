package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"loom/internal/dns"
)

const (
	defaultHandshakeTimeout     = 10 * time.Second
	defaultEarlyReadTimeout     = 3 * time.Second
	defaultEscalationBudget     = 12 * time.Second
	defaultMaxEscalations       = 6
	defaultEarlyRelayMaxElapsed = 5 * time.Second
	defaultEarlyRelayMaxRxBytes = int64(64 * 1024)
	defaultEarlyRelayCooldown   = 2 * time.Second
)

// Server is a loopback-only HTTP CONNECT proxy that applies DPI desync exclusively
// to Discord domains.
type Server struct {
	resolver             *dns.Resolver
	allowlist            *Allowlist
	strategy             atomic.Pointer[StrategySpec]
	handshakeTimeout     time.Duration
	earlyReadTimeout     time.Duration
	escalationBudget     time.Duration
	maxEscalations       int
	earlyRelayMaxElapsed time.Duration
	earlyRelayMaxRxBytes int64
	earlyRelayCooldown   time.Duration
	customDial           func(ctx context.Context, network, addr string) (net.Conn, error)
	logger               *slog.Logger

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

	escMu            sync.RWMutex
	escEnabled       bool
	escLadder        []StrategySpec
	onEscalate       func(host string, oldSpec, newSpec StrategySpec, attempt int)
	escSeqMu         sync.Mutex
	escRelayCooldown map[string]time.Time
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

// WithEarlyReadTimeout sets how long handleConn waits for upstream's initial ServerHello
// bytes before triggering Early-RST strategy escalation.
func WithEarlyReadTimeout(d time.Duration) Option {
	return func(s *Server) {
		if d > 0 {
			s.earlyReadTimeout = d
		}
	}
}

// WithEscalationBudget caps total wall-clock time spent trying harsher strategies per connection.
func WithEscalationBudget(d time.Duration) Option {
	return func(s *Server) {
		if d > 0 {
			s.escalationBudget = d
		}
	}
}

// WithMaxEscalations caps how many harsher strategies are attempted on Early-RST.
func WithMaxEscalations(n int) Option {
	return func(s *Server) {
		if n > 0 {
			s.maxEscalations = n
		}
	}
}

// EnableEscalation turns on transparent live Early-RST strategy escalation after startup probing.
func (s *Server) EnableEscalation(ladder []StrategySpec, onEscalate func(host string, oldSpec, newSpec StrategySpec, attempt int)) {
	copied := make([]StrategySpec, len(ladder))
	copy(copied, ladder)

	s.escMu.Lock()
	s.escEnabled = len(copied) > 0
	s.escLadder = copied
	s.onEscalate = onEscalate
	s.escMu.Unlock()
}

// NewServer constructs an HTTP CONNECT proxy Server with the given resolver and initial strategy.
func NewServer(resolver *dns.Resolver, spec StrategySpec, opts ...Option) *Server {
	s := &Server{
		resolver:             resolver,
		allowlist:            NewAllowlist(nil),
		handshakeTimeout:     defaultHandshakeTimeout,
		earlyReadTimeout:     defaultEarlyReadTimeout,
		escalationBudget:     defaultEscalationBudget,
		maxEscalations:       defaultMaxEscalations,
		earlyRelayMaxElapsed: defaultEarlyRelayMaxElapsed,
		earlyRelayMaxRxBytes: defaultEarlyRelayMaxRxBytes,
		earlyRelayCooldown:   defaultEarlyRelayCooldown,
		escRelayCooldown:     make(map[string]time.Time),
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

func (s *Server) logRateLimitedWarn(reason, host string, err error, extra ...any) {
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

	attrs := make([]any, 0, 6+len(extra))
	attrs = append(attrs, "reason", reason, "host", host)
	if err != nil {
		attrs = append(attrs, "err", err)
	}
	attrs = append(attrs, extra...)
	s.logger.Warn("proxy baglanti uyarisi", attrs...)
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

	connStart := time.Now()
	s.totalConns.Add(1)
	isDiscord := s.allowlist.Match(host)
	if !isDiscord {
		s.logRateLimitedWarn("allowlist_bypass", host, nil, diagAttrs(s.Strategy(), false, 0, 0, 0, time.Since(connStart))...)
	}

	dialCtx, cancel := context.WithTimeout(ctx, s.handshakeTimeout)
	remote, err := dialTargetAttempt(dialCtx, s.resolver, host, port, s.handshakeTimeout, 0, s.customDial)
	cancel()
	if err != nil {
		s.totalErrors.Add(1)
		s.recordConnectError(err)
		reason := "connect_dial"
		if errors.Is(err, ErrDoH) {
			reason = "connect_doh"
		}
		s.logRateLimitedWarn(reason, host, err, diagAttrs(s.Strategy(), false, 0, 0, 0, time.Since(connStart))...)
		_ = writeAll(conn, []byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
		return
	}
	remoteClosed := false
	defer func() {
		if !remoteClosed && remote != nil {
			_ = remote.Close()
		}
	}()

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
				s.logRateLimitedWarn("tls_read", host, err, diagAttrs(s.Strategy(), false, 0, 0, 0, time.Since(connStart))...)
			}
			return
		}

		if len(initial) > 0 {
			if isClientHello {
				activeSpec := s.Strategy()
				desyncApplied := isDesyncApplied(activeSpec, true)
				relayStart := time.Now()
				writeErr := WriteClientHello(remote, initial, activeSpec)

				var (
					peekBuf [4096]byte
					peekN   int
					peekErr error
				)
				if writeErr == nil {
					_ = remote.SetReadDeadline(time.Now().Add(s.earlyReadTimeout))
					peekN, peekErr = remote.Read(peekBuf[:])
					_ = remote.SetReadDeadline(time.Time{})
				}

				if writeErr == nil && peekN > 0 {
					// Happy path: upstream responded immediately with zero escalation latency.
					if err := writeAll(conn, peekBuf[:peekN]); err != nil {
						s.totalErrors.Add(1)
						s.logRateLimitedWarn("tls_write_client", host, err,
							diagAttrs(activeSpec, desyncApplied, len(initial), int64(peekN), int64(len(initial)), time.Since(relayStart))...)
						return
					}
					stats := RelayWithStats(conn, remote)
					if stats.Err != nil {
						totalRx := int64(peekN) + stats.RxBytes
						totalTx := int64(len(initial)) + stats.TxBytes
						relayElapsed := time.Since(relayStart)
						s.totalErrors.Add(1)
						s.logRateLimitedWarn("tls_relay", host, stats.Err,
							diagAttrs(activeSpec, desyncApplied, len(initial), totalRx, totalTx, relayElapsed)...)
						if stats.RemoteErr != nil && isConnResetErr(stats.RemoteErr) &&
							totalRx < s.earlyRelayMaxRxBytes && relayElapsed < s.earlyRelayMaxElapsed {
							s.maybeEscalateOnEarlyRelayRST(host, activeSpec, totalRx, relayElapsed)
						}
					}
					return
				}

				// Upstream closed / RST / timed out before sending any bytes to client.
				cause := writeErr
				causeStage := "tls_write"
				if cause == nil {
					cause = peekErr
					causeStage = "tls_early_rst"
					if cause == nil {
						cause = io.EOF
					}
				}
				_ = remote.Close()
				remoteClosed = true

				escalatedConn, firstResp, usedSpec, handled := s.escalateClientHello(ctx, host, port, initial, activeSpec, cause)
				if !handled {
					s.totalErrors.Add(1)
					if !s.isEscalationEnabled() {
						s.logRateLimitedWarn(causeStage, host, cause,
							diagAttrs(activeSpec, desyncApplied, len(initial), 0, int64(len(initial)), time.Since(relayStart))...)
					}
					return
				}
				defer escalatedConn.Close()

				escRelayStart := time.Now()
				escDesync := isDesyncApplied(usedSpec, true)
				if err := writeAll(conn, firstResp); err != nil {
					s.totalErrors.Add(1)
					s.logRateLimitedWarn("tls_write_client", host, err,
						diagAttrs(usedSpec, escDesync, len(initial), int64(len(firstResp)), int64(len(initial)), time.Since(escRelayStart))...)
					return
				}
				stats := RelayWithStats(conn, escalatedConn)
				if stats.Err != nil {
					totalRx := int64(len(firstResp)) + stats.RxBytes
					totalTx := int64(len(initial)) + stats.TxBytes
					relayElapsed := time.Since(escRelayStart)
					s.totalErrors.Add(1)
					s.logRateLimitedWarn("tls_relay", host, stats.Err,
						diagAttrs(usedSpec, escDesync, len(initial), totalRx, totalTx, relayElapsed)...)
					if stats.RemoteErr != nil && isConnResetErr(stats.RemoteErr) &&
						totalRx < s.earlyRelayMaxRxBytes && relayElapsed < s.earlyRelayMaxElapsed {
						s.maybeEscalateOnEarlyRelayRST(host, usedSpec, totalRx, relayElapsed)
					}
				}
				return
			}

			activeSpec := s.Strategy()
			if err := writeAll(remote, initial); err != nil {
				s.totalErrors.Add(1)
				s.logRateLimitedWarn("tls_write", host, err,
					diagAttrs(activeSpec, false, len(initial), 0, int64(len(initial)), time.Since(connStart))...)
				return
			}
			stats := RelayWithStats(conn, remote)
			if stats.Err != nil {
				s.totalErrors.Add(1)
				s.logRateLimitedWarn("tls_relay", host, stats.Err,
					diagAttrs(activeSpec, false, len(initial), stats.RxBytes, int64(len(initial))+stats.TxBytes, stats.Elapsed)...)
			}
			return
		}
	}

	stats := RelayWithStats(conn, remote)
	if stats.Err != nil && isDiscord {
		s.totalErrors.Add(1)
		s.logRateLimitedWarn("tls_relay", host, stats.Err,
			diagAttrs(s.Strategy(), false, 0, stats.RxBytes, stats.TxBytes, stats.Elapsed)...)
	}
}

func (s *Server) isEscalationEnabled() bool {
	s.escMu.RLock()
	enabled := s.escEnabled && len(s.escLadder) > 0
	s.escMu.RUnlock()
	return enabled
}

func diagAttrs(spec StrategySpec, desync bool, chLen int, rxBytes, txBytes int64, elapsed time.Duration) []any {
	return []any{
		"strategy", spec.Name,
		"desync", desync,
		"ch_len", chLen,
		"rx_bytes", rxBytes,
		"tx_bytes", txBytes,
		"elapsed_ms", elapsed.Milliseconds(),
	}
}

func isDesyncApplied(spec StrategySpec, isClientHello bool) bool {
	return isClientHello && (spec.Kind != SplitDirect || spec.TCPSplitPos > 0)
}

func (s *Server) escalateClientHello(
	ctx context.Context,
	host, port string,
	clientHello []byte,
	failedSpec StrategySpec,
	initialErr error,
) (net.Conn, []byte, StrategySpec, bool) {
	escStart := time.Now()
	s.escMu.RLock()
	enabled := s.escEnabled
	ladder := s.escLadder
	onEscalate := s.onEscalate
	s.escMu.RUnlock()

	if !enabled || len(ladder) == 0 {
		return nil, nil, StrategySpec{}, false
	}

	startIdx := 0
	for i, sp := range ladder {
		if sp.Name == failedSpec.Name {
			startIdx = i + 1
			break
		}
	}
	if startIdx >= len(ladder) {
		attrs := append(diagAttrs(failedSpec, isDesyncApplied(failedSpec, true), len(clientHello), 0, int64(len(clientHello)), time.Since(escStart)),
			"tried_strategies", failedSpec.Name)
		s.logRateLimitedWarn("tls_early_rst", host, initialErr, attrs...)
		return nil, nil, StrategySpec{}, false
	}

	candidates := ladder[startIdx:]
	if len(candidates) > s.maxEscalations {
		candidates = candidates[:s.maxEscalations]
	}

	deadline := time.Now().Add(s.escalationBudget)
	tried := make([]string, 0, 1+len(candidates))
	tried = append(tried, failedSpec.Name)
	lastErr := initialErr
	var peekBuf [4096]byte

	for i, cand := range candidates {
		remaining := time.Until(deadline)
		if ctx.Err() != nil || remaining <= 0 {
			break
		}

		attempt := i + 1
		tried = append(tried, cand.Name)

		perTimeout := min(s.handshakeTimeout, remaining)
		dialCtx, cancel := context.WithTimeout(ctx, perTimeout)
		candConn, dialErr := dialTargetAttempt(dialCtx, s.resolver, host, port, perTimeout, attempt, s.customDial)
		cancel()
		if dialErr != nil {
			lastErr = dialErr
			continue
		}

		if wErr := WriteClientHello(candConn, clientHello, cand); wErr != nil {
			_ = candConn.Close()
			lastErr = wErr
			continue
		}

		readWait := min(s.earlyReadTimeout, time.Until(deadline))
		if readWait <= 0 {
			_ = candConn.Close()
			break
		}
		_ = candConn.SetReadDeadline(time.Now().Add(readWait))
		rn, rErr := candConn.Read(peekBuf[:])
		_ = candConn.SetReadDeadline(time.Time{})

		if rn >= 2 && peekBuf[0] == TLSRecordHandshake && peekBuf[1] == 0x03 {
			s.promoteStrategy(host, failedSpec, cand, attempt, onEscalate)
			resp := make([]byte, rn)
			copy(resp, peekBuf[:rn])
			return candConn, resp, cand, true
		}

		_ = candConn.Close()
		if rErr != nil {
			lastErr = rErr
		} else {
			lastErr = fmt.Errorf("unexpected non-TLS response (%d bytes)", rn)
		}
	}

	attrs := append(diagAttrs(failedSpec, isDesyncApplied(failedSpec, true), len(clientHello), 0, int64(len(clientHello)), time.Since(escStart)),
		"tried_strategies", strings.Join(tried, ","))
	s.logRateLimitedWarn("tls_early_rst", host, lastErr, attrs...)
	return nil, nil, StrategySpec{}, false
}

func (s *Server) maybeEscalateOnEarlyRelayRST(host string, usedSpec StrategySpec, rxBytes int64, elapsed time.Duration) bool {
	s.escMu.RLock()
	enabled := s.escEnabled
	ladder := s.escLadder
	onEscalate := s.onEscalate
	s.escMu.RUnlock()

	if !enabled || len(ladder) == 0 {
		return false
	}

	s.escSeqMu.Lock()
	cur := s.Strategy()
	if cur.Name != usedSpec.Name {
		s.escSeqMu.Unlock()
		return false
	}
	if s.escRelayCooldown == nil {
		s.escRelayCooldown = make(map[string]time.Time)
	}
	now := time.Now()
	if last, ok := s.escRelayCooldown[usedSpec.Name]; ok && now.Sub(last) < s.earlyRelayCooldown {
		s.escSeqMu.Unlock()
		return false
	}

	idx := -1
	for i, sp := range ladder {
		if sp.Name == usedSpec.Name {
			idx = i
			break
		}
	}
	var nextSpec StrategySpec
	found := false
	for i := idx + 1; i < len(ladder); i++ {
		if ladder[i].SeparateTCP {
			nextSpec = ladder[i]
			found = true
			break
		}
	}
	if !found {
		s.escSeqMu.Unlock()
		return false
	}

	s.SetStrategy(nextSpec)
	s.escRelayCooldown[usedSpec.Name] = now
	s.escSeqMu.Unlock()

	if s.logger != nil {
		s.logger.Info("early-relay RST sonrasi strateji yukseltildi",
			"host", host,
			"old", usedSpec.Name,
			"new", nextSpec.Name,
			"rx_bytes", rxBytes,
			"elapsed_ms", elapsed.Milliseconds(),
		)
	}
	if onEscalate != nil {
		go onEscalate(host, usedSpec, nextSpec, 1)
	}
	return true
}

func (s *Server) promoteStrategy(
	host string,
	oldSpec, newSpec StrategySpec,
	attempt int,
	onEscalate func(host string, oldSpec, newSpec StrategySpec, attempt int),
) {
	s.escSeqMu.Lock()
	cur := s.Strategy()
	promoted := false
	if cur.Name != newSpec.Name {
		s.SetStrategy(newSpec)
		promoted = true
	}
	s.escSeqMu.Unlock()

	if !promoted {
		return
	}

	if s.logger != nil {
		s.logger.Info("calisma zamani strateji yukseltildi",
			"host", host,
			"old", oldSpec.Name,
			"new", newSpec.Name,
			"attempt", attempt,
		)
	}
	if onEscalate != nil {
		go onEscalate(host, oldSpec, newSpec, attempt)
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
