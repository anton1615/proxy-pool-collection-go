package foxyclient

import (
	"errors"
	"io"
	"net"
	"time"
)

const (
	relayReadChunk        = 65536
	halfCloseDrainTimeout = 120 * time.Second
)

var errIdleTimeout = errors.New("idle timeout")

func pumpClientToUpstream(client net.Conn, upstream tunnelStream, idle time.Duration) error {
	defer upstream.CloseWrite()
	buf := make([]byte, relayReadChunk)
	for {
		if idle > 0 {
			_ = client.SetReadDeadline(time.Now().Add(idle))
		}
		n, err := client.Read(buf)
		if n > 0 {
			if _, werr := upstream.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if err != nil {
			if isTimeout(err) && idle > 0 {
				return errIdleTimeout
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			if isConnClosed(err) {
				return nil
			}
			return err
		}
	}
}

func pumpUpstreamToClient(upstream tunnelStream, client net.Conn, idle time.Duration) error {
	defer closeWriteConn(client)
	buf := make([]byte, relayReadChunk)
	for {
		if idle > 0 {
			_ = upstreamBodySetReadDeadline(upstream, idle)
		}
		n, err := upstream.Read(buf)
		if n > 0 {
			if _, werr := client.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// relayBidirectional pumps both directions. When one direction finishes
// cleanly (a half-close), the other gets up to 120s to drain remaining data
// before the tunnel is forced closed. An error tears both sides down at once.
func relayBidirectional(client net.Conn, upstream tunnelStream, idle time.Duration) {
	type result struct {
		side string
		err  error
	}
	done := make(chan result, 2)
	go func() { done <- result{"up", pumpClientToUpstream(client, upstream, idle)} }()
	go func() { done <- result{"down", pumpUpstreamToClient(upstream, client, idle)} }()

	first := <-done
	if first.err != nil {
		upstream.Close()
		_ = client.Close()
		<-done
		return
	}
	select {
	case second := <-done:
		if second.err != nil {
			upstream.Close()
			_ = client.Close()
		}
	case <-time.After(halfCloseDrainTimeout):
	}
	upstream.Close()
	_ = client.Close()
	// Drain a possibly blocked goroutine after closing both sides.
	select {
	case <-done:
	default:
	}
}

// upstreamBodySetReadDeadline is a no-op for now: the shared http.Transport
// body does not expose per-stream read deadlines, and the H2 keepalive plus
// write deadline already bound dead upstreams. Kept as a single hook so the
// relay reads clearly.
func upstreamBodySetReadDeadline(tunnelStream, time.Duration) error { return nil }

func closeWriteConn(conn net.Conn) {
	type closeWriter interface{ CloseWrite() error }
	if cw, ok := conn.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isConnClosed(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe)
}
