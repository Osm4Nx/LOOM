package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"loom/internal/dns"
)

const tcpKeepAlivePeriod = 30 * time.Second

var relayBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 32*1024)
		return &buf
	},
}

// RelayStats summarizes byte counters, duration, and directional errors of a TCP relay.
type RelayStats struct {
	RxBytes   int64
	TxBytes   int64
	Elapsed   time.Duration
	RemoteErr error
	ClientErr error
	Err       error
}

var (
	// ErrDoH classifies upstream DNS resolution failures inside the proxy.
	ErrDoH = errors.New("doh_err")
	// ErrDial classifies upstream TCP connection failures inside the proxy.
	ErrDial = errors.New("dial_err")
)

func dialTarget(
	ctx context.Context,
	resolver *dns.Resolver,
	host, port string,
	timeout time.Duration,
	customDial func(ctx context.Context, network, addr string) (net.Conn, error),
) (net.Conn, error) {
	return dialTargetAttempt(ctx, resolver, host, port, timeout, 0, customDial)
}

func dialTargetAttempt(
	ctx context.Context,
	resolver *dns.Resolver,
	host, port string,
	timeout time.Duration,
	attempt int,
	customDial func(ctx context.Context, network, addr string) (net.Conn, error),
) (net.Conn, error) {
	if customDial != nil {
		conn, err := customDial(ctx, "tcp", net.JoinHostPort(host, port))
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrDial, err)
		}
		configureTCPConn(conn)
		return conn, nil
	}

	addrs, err := resolver.Resolve(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve %s: %v", ErrDoH, host, err)
	}

	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: tcpKeepAlivePeriod,
	}

	var errs []error
	start := 0
	if len(addrs) > 0 && attempt > 0 {
		start = attempt % len(addrs)
	}
	for i := range len(addrs) {
		addr := addrs[(start+i)%len(addrs)]
		target := net.JoinHostPort(addr.String(), port)
		conn, err := dialer.DialContext(ctx, "tcp", target)
		if err == nil {
			configureTCPConn(conn)
			return conn, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", target, err))
	}

	return nil, fmt.Errorf("%w: dial %s:%s failed: %v", ErrDial, host, port, errors.Join(errs...))
}

func configureTCPConn(conn net.Conn) {
	if tc, ok := unwrapTCPConn(conn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(tcpKeepAlivePeriod)
		_ = tc.SetNoDelay(true)
	}
}

// Relay runs an untimed bidirectional TCP tunnel between client and remote.
// All deadlines are cleared so long-lived Discord gateway WebSockets never time out.
func Relay(client, remote net.Conn) error {
	return RelayWithStats(client, remote).Err
}

// RelayWithStats runs an untimed bidirectional TCP tunnel between client and remote
// and returns transferred byte counts, duration, and directional errors.
func RelayWithStats(client, remote net.Conn) RelayStats {
	start := time.Now()
	var stats RelayStats

	_ = client.SetDeadline(time.Time{})
	_ = remote.SetDeadline(time.Time{})

	// Drain any buffered client bytes before copying directly from the underlying TCPConn.
	if bc, ok := client.(*BufferedConn); ok {
		buffered, err := bc.DrainBuffered()
		if err != nil {
			stats.Elapsed = time.Since(start)
			if !isBenignCloseErr(err) {
				stats.ClientErr = err
				stats.Err = err
			}
			return stats
		}
		if len(buffered) > 0 {
			nw, err := writeAllCount(remote, buffered)
			stats.TxBytes += int64(nw)
			if err != nil {
				stats.Elapsed = time.Since(start)
				if !isBenignCloseErr(err) {
					stats.RemoteErr = err
					stats.Err = err
				}
				return stats
			}
		}
		client = bc.Unwrap()
	}

	var (
		wg                     sync.WaitGroup
		txBytes, rxBytes       int64
		cReadErr, rWriteErr    error
		rReadErr, cWriteErr    error
	)
	wg.Add(2)

	go func() {
		defer wg.Done()
		txBytes, cReadErr, rWriteErr = copyBuffered(remote, client)
		closeWrite(remote)
	}()

	go func() {
		defer wg.Done()
		rxBytes, rReadErr, cWriteErr = copyBuffered(client, remote)
		closeWrite(client)
	}()

	wg.Wait()

	stats.TxBytes += txBytes
	stats.RxBytes += rxBytes
	stats.Elapsed = time.Since(start)

	if rReadErr != nil && !isBenignCloseErr(rReadErr) {
		stats.RemoteErr = rReadErr
	} else if rWriteErr != nil && !isBenignCloseErr(rWriteErr) {
		stats.RemoteErr = rWriteErr
	}

	if cReadErr != nil && !isBenignCloseErr(cReadErr) {
		stats.ClientErr = cReadErr
	} else if cWriteErr != nil && !isBenignCloseErr(cWriteErr) {
		stats.ClientErr = cWriteErr
	}

	if stats.RemoteErr != nil {
		stats.Err = stats.RemoteErr
	} else {
		stats.Err = stats.ClientErr
	}
	return stats
}

func copyBuffered(dst, src net.Conn) (written int64, readErr, writeErr error) {
	bufPtr := relayBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer relayBufPool.Put(bufPtr)

	for {
		nr, rErr := src.Read(buf)
		if nr > 0 {
			nw, wErr := writeAllCount(dst, buf[:nr])
			written += int64(nw)
			if wErr != nil {
				return written, rErr, wErr
			}
		}
		if rErr != nil {
			return written, rErr, nil
		}
	}
}

func writeAllCount(w net.Conn, data []byte) (int, error) {
	total := 0
	for len(data) > 0 {
		n, err := w.Write(data)
		total += n
		data = data[n:]
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, net.ErrClosed
		}
	}
	return total, nil
}

func closeWrite(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func isBenignCloseErr(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed)
}

func isConnResetErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && errno == syscall.Errno(10054) { // WSAECONNRESET
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "wsaeconnreset") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "forcibly closed")
}
