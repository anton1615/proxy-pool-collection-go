package ws

import (
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Relay accepts SOCKS5 or HTTP CONNECT on the public port and bridges to the
// current tunnel's inner SOCKS port. It flips atomically during rotation while
// counting connections per target for drain decisions.
type Relay struct {
	port int
	ln   net.Listener
	stop chan struct{}

	target atomic.Int64
	// wake brings a parked tunnel back and returns its inner port; nil parks
	// nothing. lastIn is when the port last accepted a connection.
	wake   func() int
	lastIn atomic.Int64
	mu     sync.Mutex
	active int
	byPort map[int]int
	conns  map[uint64]*relayConn
	nextID uint64
}

type relayConn struct {
	c        net.Conn
	u        net.Conn
	port     int
	lastUp   time.Time
	lastDown time.Time
}

// startRelay binds the public port.
func startRelay(host string, port int) (*Relay, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	r := &Relay{port: port, ln: ln, stop: make(chan struct{}),
		byPort: map[int]int{}, conns: map[uint64]*relayConn{}}
	r.lastIn.Store(time.Now().UnixNano())
	go r.acceptLoop()
	return r, nil
}

// SetTarget flips new connections to an inner SOCKS port.
func (r *Relay) SetTarget(port int) { r.target.Store(int64(port)) }

// Active is the current connection count.
func (r *Relay) Active() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.active
}

func (r *Relay) acceptLoop() {
	for {
		c, err := r.ln.Accept()
		if err != nil {
			return
		}
		r.lastIn.Store(time.Now().UnixNano())
		target := int(r.target.Load())
		if target == 0 && r.wake != nil {
			target = r.wake()
		}
		if target == 0 {
			_ = c.Close()
			continue
		}
		u, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(target)), 10*time.Second)
		if err != nil {
			_ = c.Close()
			continue
		}
		go r.serve(c, u, target)
	}
}

func (r *Relay) serve(c, u net.Conn, target int) {
	id := r.register(c, u, target)
	if !bridge(c, u) {
		r.drop(id)
		return
	}
	r.pipe(c, u, id)
}

func (r *Relay) register(c, u net.Conn, target int) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nextID++
	id := r.nextID
	now := time.Now()
	r.conns[id] = &relayConn{c: c, u: u, port: target, lastUp: now, lastDown: now}
	r.active++
	r.byPort[target]++
	return id
}

func (r *Relay) drop(id uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.conns[id]
	if e == nil {
		return
	}
	delete(r.conns, id)
	r.active--
	r.byPort[e.port]--
	if r.byPort[e.port] < 0 {
		r.byPort[e.port] = 0
	}
	_ = e.c.Close()
	_ = e.u.Close()
}

func (r *Relay) pipe(c, u net.Conn, id uint64) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn, touch func()) {
		buf := make([]byte, 64*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				touch()
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(u, c, func() { r.touch(id, false) })
	go cp(c, u, func() { r.touch(id, true) })
	<-done
	close := func() { r.drop(id) }
	close()
}

func (r *Relay) touch(id uint64, upstream bool) {
	r.mu.Lock()
	if e := r.conns[id]; e != nil {
		if upstream {
			e.lastUp = time.Now()
		} else {
			e.lastDown = time.Now()
		}
	}
	r.mu.Unlock()
}

// KillIdle drops connections on target whose request and response streams are
// both past their grace, so ActiveFor falls with them. Active streams keep
// refreshing and survive.
func (r *Relay) KillIdle(target int, graceReq, graceResp time.Duration) {
	now := time.Now()
	r.mu.Lock()
	var victims []uint64
	for id, e := range r.conns {
		if e.port != target {
			continue
		}
		if now.Sub(e.lastDown) >= graceReq && now.Sub(e.lastUp) >= graceResp {
			victims = append(victims, id)
		}
	}
	r.mu.Unlock()
	for _, id := range victims {
		r.drop(id)
	}
}

// ActiveFor reports the connections currently bound to one inner port.
func (r *Relay) ActiveFor(port int) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byPort[port]
}

// IdleFor reports how long the port has seen no client: no accept and no
// relay byte in either direction.
func (r *Relay) IdleFor() time.Duration {
	last := r.lastIn.Load()
	r.mu.Lock()
	for _, e := range r.conns {
		for _, stamp := range [2]time.Time{e.lastUp, e.lastDown} {
			if n := stamp.UnixNano(); n > last {
				last = n
			}
		}
	}
	r.mu.Unlock()
	return time.Since(time.Unix(0, last))
}

// Close stops the listener and drops all live bridged connections.
func (r *Relay) Close() {
	select {
	case <-r.stop:
	default:
		close(r.stop)
	}
	_ = r.ln.Close()
	r.mu.Lock()
	conns := make([]*relayConn, 0, len(r.conns))
	for _, e := range r.conns {
		conns = append(conns, e)
	}
	r.mu.Unlock()
	for _, e := range conns {
		_ = e.c.Close()
		_ = e.u.Close()
	}
}

// bridge performs the client handshake and dials upstream through the tunnel's
// SOCKS port. Returns false when the connection should be dropped.
func bridge(c, u net.Conn) bool {
	_ = c.SetDeadline(time.Now().Add(60 * time.Second))
	head := make([]byte, 1)
	if !readFull(c, head) {
		return false
	}
	switch {
	case head[0] == 5:
		n := make([]byte, 1)
		if !readFull(c, n) {
			return false
		}
		methods := make([]byte, int(n[0]))
		if !readFull(c, methods) || !writeAll(c, []byte{5, 0}) {
			return false
		}
		req := make([]byte, 4)
		if !readFull(c, req) || req[1] != 1 {
			writeAll(c, []byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
			return false
		}
		host, port, ok := readSocksAddr(c, req[3])
		if !ok || !dialSocks(u, host, port) {
			writeAll(c, []byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return false
		}
		if !writeAll(c, []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}) {
			return false
		}
	case head[0] == 'C' || head[0] == 'c':
		line := []byte{head[0]}
		buf := make([]byte, 4096)
		for !hasHeaderEnd(line) {
			if len(line) > 32768 {
				writeAll(c, []byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
				return false
			}
			n, err := c.Read(buf)
			if n > 0 {
				line = append(line, buf[:n]...)
			}
			if err != nil {
				writeAll(c, []byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
				return false
			}
		}
		headEnd := indexHeaderEnd(line)
		requestLine := string(line[:indexCRLF(line)])
		parts := splitRequestLine(requestLine)
		if len(parts) < 2 || upper(parts[0]) != "CONNECT" {
			writeAll(c, []byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
			return false
		}
		host, port, ok := splitHostPort(parts[1])
		if !ok || !dialSocks(u, host, port) {
			writeAll(c, []byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
			return false
		}
		if !writeAll(c, []byte("HTTP/1.1 200 Connection Established\r\n\r\n")) {
			return false
		}
		if left := line[headEnd:]; len(left) > 0 {
			if !writeAll(u, left) {
				return false
			}
		}
	default:
		writeAll(c, []byte("HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		return false
	}
	_ = c.SetDeadline(time.Time{})
	_ = u.SetDeadline(time.Time{})
	return true
}

func dialSocks(u net.Conn, host string, port int) bool {
	_ = u.SetDeadline(time.Now().Add(25 * time.Second))
	if !writeAll(u, []byte{5, 1, 0}) {
		return false
	}
	resp := make([]byte, 2)
	if !readFull(u, resp) || resp[0] != 5 {
		return false
	}
	if len(host) > 255 {
		return false
	}
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if !writeAll(u, req) {
		return false
	}
	reply := make([]byte, 10)
	if !readFull(u, reply) || len(reply) < 2 || reply[1] != 0 {
		return false
	}
	return true
}

func readSocksAddr(c net.Conn, atyp byte) (string, int, bool) {
	var host string
	switch atyp {
	case 1:
		b := make([]byte, 4)
		if !readFull(c, b) {
			return "", 0, false
		}
		host = net.IP(b).String()
	case 3:
		n := make([]byte, 1)
		if !readFull(c, n) {
			return "", 0, false
		}
		b := make([]byte, int(n[0]))
		if !readFull(c, b) {
			return "", 0, false
		}
		host = string(b)
	case 4:
		b := make([]byte, 16)
		if !readFull(c, b) {
			return "", 0, false
		}
		host = net.IP(b).String()
	default:
		return "", 0, false
	}
	p := make([]byte, 2)
	if !readFull(c, p) {
		return "", 0, false
	}
	return host, int(binary.BigEndian.Uint16(p)), true
}

func readFull(c net.Conn, b []byte) bool {
	_, err := io.ReadFull(c, b)
	return err == nil
}

func writeAll(c net.Conn, b []byte) bool {
	_, err := c.Write(b)
	return err == nil
}

func hasHeaderEnd(b []byte) bool { return indexHeaderEnd(b) >= 0 }

func indexHeaderEnd(b []byte) int {
	for i := 0; i+3 < len(b); i++ {
		if b[i] == '\r' && b[i+1] == '\n' && b[i+2] == '\r' && b[i+3] == '\n' {
			return i + 4
		}
	}
	return -1
}

func indexCRLF(b []byte) int {
	for i := 0; i+1 < len(b); i++ {
		if b[i] == '\r' && b[i+1] == '\n' {
			return i
		}
	}
	return len(b)
}

func splitRequestLine(line string) []string {
	var out []string
	start := 0
	for i := 0; i < len(line); i++ {
		if line[i] == ' ' {
			if i > start {
				out = append(out, line[start:i])
			}
			start = i + 1
		}
	}
	if start < len(line) {
		out = append(out, line[start:])
	}
	return out
}

func splitHostPort(hp string) (string, int, bool) {
	host, portStr, err := net.SplitHostPort(hp)
	if err != nil {
		return "", 0, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", 0, false
	}
	return host, port, true
}

func upper(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'a' && b[i] <= 'z' {
			b[i] -= 32
		}
	}
	return string(b)
}
