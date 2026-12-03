package urn

import (
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Front is one stable public port that relays to the backend current when a
// connection arrived. The main profile terminates SOCKS5 and HTTP CONNECT and
// re-dials through the inner SOCKS5 adapter; the roar profile relays bytes.
type Front struct {
	host   string
	port   int
	bridge bool

	backend atomic.Value // string address
	ln      net.Listener
	closed  atomic.Bool

	// wake restarts a parked backend and returns its address; nil parks
	// nothing. lastIn is when the port last accepted a connection.
	wake   func() string
	lastIn atomic.Int64

	mu     sync.Mutex
	relays map[uint64]*relay
	nextID uint64
}

type relay struct {
	backend  string
	lastUp   atomic.Int64
	lastDown atomic.Int64
	client   net.Conn
	upstream net.Conn
}

func newFront(host string, port int, bridge bool) *Front {
	f := &Front{host: host, port: port, bridge: bridge, relays: map[uint64]*relay{}}
	f.backend.Store("")
	f.lastIn.Store(time.Now().UnixNano())
	return f
}

func (f *Front) start() error {
	ln, err := net.Listen("tcp", net.JoinHostPort(f.host, strconv.Itoa(f.port)))
	if err != nil {
		return err
	}
	f.ln = ln
	go f.acceptLoop()
	return nil
}

func (f *Front) acceptLoop() {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(conn)
	}
}

// close stops accepting; connections already relayed keep running until their
// backend goes away (the live wrapper does the same).
func (f *Front) close() {
	if f == nil {
		return
	}
	f.closed.Store(true)
	if f.ln != nil {
		_ = f.ln.Close()
	}
}

func (f *Front) pointAt(addr string) { f.backend.Store(addr) }

func (f *Front) currentBackend() string {
	v, _ := f.backend.Load().(string)
	return v
}

func (f *Front) relayCount(backend string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.relays {
		if r.backend == backend {
			n++
		}
	}
	return n
}

func (f *Front) totalRelays() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.relays)
}

// idleFor reports how long the port has seen no client: no accept and no
// relay byte in either direction.
func (f *Front) idleFor() time.Duration {
	last := f.lastIn.Load()
	f.mu.Lock()
	for _, r := range f.relays {
		for _, stamp := range [2]int64{r.lastUp.Load(), r.lastDown.Load()} {
			if stamp > last {
				last = stamp
			}
		}
	}
	f.mu.Unlock()
	return time.Since(time.Unix(0, last))
}

// killIdle closes connections on backend that have been silent in both
// directions past their grace and forgets them at once, so relayCount drops
// with them. A request awaiting its first byte keeps lastDown fresh; a live
// stream keeps lastUp fresh.
func (f *Front) killIdle(backend string, graceReq, graceResp time.Duration) int {
	now := time.Now().UnixNano()
	f.mu.Lock()
	var doomed []*relay
	for id, r := range f.relays {
		if r.backend != backend {
			continue
		}
		if now-r.lastDown.Load() < int64(graceReq) {
			continue
		}
		if now-r.lastUp.Load() < int64(graceResp) {
			continue
		}
		delete(f.relays, id)
		doomed = append(doomed, r)
	}
	f.mu.Unlock()
	for _, r := range doomed {
		_ = r.client.Close()
		_ = r.upstream.Close()
	}
	return len(doomed)
}

func (f *Front) handle(client net.Conn) {
	f.lastIn.Store(time.Now().UnixNano())
	backendAddr := f.currentBackend()
	if backendAddr == "" && f.wake != nil {
		backendAddr = f.wake()
	}
	if backendAddr == "" {
		_ = client.Close()
		return
	}
	var upstream net.Conn
	deadline := time.Now().Add(backendDialRetryWindow * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", backendAddr, backendDialAttemptTimeout*time.Second)
		if err == nil {
			upstream = conn
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if upstream == nil {
		_ = client.Close()
		return
	}
	if f.bridge {
		if !f.bridgeHandshake(client, upstream) {
			_ = client.Close()
			_ = upstream.Close()
			return
		}
	}
	_ = client.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})

	entry := &relay{backend: backendAddr, client: client, upstream: upstream}
	now := time.Now().UnixNano()
	entry.lastUp.Store(now)
	entry.lastDown.Store(now)
	f.mu.Lock()
	f.nextID++
	id := f.nextID
	f.relays[id] = entry
	f.mu.Unlock()

	done := make(chan struct{}, 2)
	go func() {
		pump(upstream, client, &entry.lastDown)
		done <- struct{}{}
	}()
	go func() {
		pump(client, upstream, &entry.lastUp)
		done <- struct{}{}
	}()
	<-done
	_ = client.Close()
	_ = upstream.Close()
	<-done

	f.mu.Lock()
	delete(f.relays, id)
	f.mu.Unlock()
	_ = client.Close()
	_ = upstream.Close()
}

// pump copies src to dst and stamps the arrival direction after each write.
func pump(dst, src net.Conn, mark *atomic.Int64) {
	buf := make([]byte, 65536)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
			mark.Store(time.Now().UnixNano())
		}
		if err != nil {
			return
		}
	}
}

func (f *Front) bridgeHandshake(client, upstream net.Conn) bool {
	_ = client.SetReadDeadline(time.Now().Add(handshakeSeconds * time.Second))
	first := make([]byte, 1)
	if _, err := io.ReadFull(client, first); err != nil {
		return false
	}
	switch {
	case first[0] == 0x05:
		return f.socks5Bridge(client, upstream)
	case first[0] == 'C' || first[0] == 'c':
		return f.connectBridge(client, upstream, first[0])
	default:
		_ = client.SetReadDeadline(time.Time{})
		_, _ = io.WriteString(client, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return false
	}
}

// socks5Bridge finishes the client's SOCKS5 handshake, dials the target through
// the adapter, and answers. Malformed requests drop without a reply; an inner
// refusal answers REP=5, exactly like the live bridge.
func (f *Front) socks5Bridge(client, upstream net.Conn) bool {
	_ = client.SetReadDeadline(time.Time{})
	head := make([]byte, 1)
	if _, err := io.ReadFull(client, head); err != nil {
		return false
	}
	methods := make([]byte, int(head[0]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return false
	}
	if _, err := client.Write([]byte{5, 0}); err != nil {
		return false
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(client, req); err != nil {
		return false
	}
	if req[1] != 1 {
		return false
	}
	var host string
	switch req[3] {
	case 1:
		raw := make([]byte, 4)
		if _, err := io.ReadFull(client, raw); err != nil {
			return false
		}
		host = net.IP(raw).String()
	case 3:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(client, lenBuf); err != nil {
			return false
		}
		name := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(client, name); err != nil {
			return false
		}
		host = string(name)
	default:
		raw := make([]byte, 16)
		if _, err := io.ReadFull(client, raw); err != nil {
			return false
		}
		host = "127.0.0.1"
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(client, portBuf); err != nil {
		return false
	}
	port := int(binary.BigEndian.Uint16(portBuf))
	if !socks5Dial(upstream, host, port) {
		_, _ = client.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return false
	}
	_, err := client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	return err == nil
}

// connectBridge parses an HTTP CONNECT request, dials through the adapter, and
// answers 200 (or 502). Leftover bytes after the headers go to the adapter.
func (f *Front) connectBridge(client, upstream net.Conn, first byte) bool {
	buf := []byte{first}
	for !strings.Contains(string(buf), "\r\n\r\n") {
		_ = client.SetReadDeadline(time.Now().Add(handshakeSeconds * time.Second))
		chunk := make([]byte, 4096)
		n, err := client.Read(chunk)
		if n > 0 {
			buf = append(buf, chunk[:n]...)
		}
		if err != nil {
			return f.httpFail(client)
		}
		if len(buf) > 64*1024 {
			return f.httpFail(client)
		}
	}
	_ = client.SetReadDeadline(time.Time{})
	line := string(buf)
	if idx := strings.Index(line, "\r\n"); idx >= 0 {
		line = line[:idx]
	}
	parts := strings.Fields(line)
	if len(parts) < 2 || !strings.EqualFold(parts[0], "CONNECT") {
		return f.httpFail(client)
	}
	host, portStr, ok := strings.Cut(parts[1], ":")
	if ok {
		// Cut keeps searching for the first colon; rpartition semantics use
		// the last one, which matters for bare IPv6 literals.
		if idx := strings.LastIndexByte(parts[1], ':'); idx > 0 {
			host, portStr = parts[1][:idx], parts[1][idx+1:]
		}
	} else {
		host, portStr = parts[1], ""
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || host == "" {
		return f.httpFail(client)
	}
	if !socks5Dial(upstream, host, port) {
		return f.httpFail(client)
	}
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return false
	}
	if idx := strings.Index(string(buf), "\r\n\r\n"); idx >= 0 && idx+4 < len(buf) {
		if _, err := upstream.Write(buf[idx+4:]); err != nil {
			return false
		}
	}
	return true
}

func (f *Front) httpFail(client net.Conn) bool {
	_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
	return false
}

// socks5Dial asks the adapter to CONNECT. The live bridge always uses a domain
// ATYP, even when the client sent an IP literal.
func socks5Dial(conn net.Conn, host string, port int) bool {
	if len(host) > 255 {
		return false
	}
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return false
	}
	_ = conn.SetReadDeadline(time.Now().Add(socks5InnerTimeoutSeconds * time.Second))
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(conn, greeting); err != nil {
		return false
	}
	if greeting[0] != 5 {
		return false
	}
	req := make([]byte, 0, 7+len(host))
	req = append(req, 5, 1, 0, 3, byte(len(host)))
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return false
	}
	_ = conn.SetReadDeadline(time.Now().Add(socks5InnerTimeoutSeconds * time.Second))
	reply := make([]byte, 10)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return false
	}
	if reply[1] != 0 {
		return false
	}
	_ = conn.SetReadDeadline(time.Time{})
	return true
}

// String reports the front's listen address for logs and tests.
func (f *Front) String() string {
	return net.JoinHostPort(f.host, strconv.Itoa(f.port))
}
