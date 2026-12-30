package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"loom/internal/dns"
)

const tcpKeepAlivePeriod = 30 * time.Second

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
	_ = client.SetDeadline(time.Time{})
	_ = remote.SetDeadline(time.Time{})

	// Drain any buffered client bytes before copying directly from the underlying TCPConn.
	if bc, ok := client.(*BufferedConn); ok {
		buffered, err := bc.DrainBuffered()
		if err != nil {
			return err
		}
		if len(buffered) > 0 {
			if err := writeAll(remote, buffered); err != nil {
				return err
			}
		}
		client = bc.Unwrap()
	}

	var wg sync.WaitGroup
	wg.Add(2)

	errCh := make(chan error, 2)

	copyDir := func(dst, src net.Conn) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		closeWrite(dst)
		if err != nil && !isBenignCloseErr(err) {
			errCh <- err
		}
	}

	go copyDir(remote, client)
	go copyDir(client, remote)

	wg.Wait()
	close(errCh)

	for err := range errCh {
		if err != nil {
			return err
		}
	}
	return nil
}

func closeWrite(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func isBenignCloseErr(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed)
}
