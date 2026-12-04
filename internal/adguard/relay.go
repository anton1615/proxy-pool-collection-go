package adguard

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const maxHead = 32768

// Relay is one client's public port: it terminates SOCKS5 or HTTP CONNECT
// and opens one tunnel to the node per connection.
type Relay struct {
	pool *Pool
	uid  string
	port int
	ln   *net.TCPListener

	mu       sync.Mutex
	conns    map[uint64]*relayConn
	seq      uint64
	parked   bool
	closed   bool
	loopDone chan struct{}
	// parkFd is the listener fd while the parker watches it, -1 otherwise.
	parkFd   int32
	lastSeen atomic.Int64
}

type relayConn struct {
	client   *bufferedConn
	upstream net.Conn
	email    string
	lastUp   atomic.Int64
	lastDown atomic.Int64
}

// bufferedConn reads through a bufio.Reader, so bytes buffered while the
// target was parsed still reach the tunnel.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func startRelay(p *Pool, uid string, port int) (*Relay, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort(p.opt.BindHost, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	tcp := ln.(*net.TCPListener)
	r := &Relay{pool: p, uid: uid, port: tcp.Addr().(*net.TCPAddr).Port, ln: tcp,
		conns: map[uint64]*relayConn{}, parkFd: -1}
	r.start()
	return r, nil
}

func (r *Relay) touch() { r.lastSeen.Store(time.Now().UnixNano()) }

// start runs the accept loop; the parker calls it again to wake a parked relay.
func (r *Relay) start() {
	done := make(chan struct{})
	// lastSeen is refreshed under the lock park() checks it with: a relay
	// just woken cannot be parked again before its accept loop has started.
	r.mu.Lock()
	r.parked = false
	r.loopDone = done
	r.lastSeen.Store(time.Now().UnixNano())
	r.mu.Unlock()
	go r.acceptLoop(done)
}

func (r *Relay) acceptLoop(done chan struct{}) {
	defer close(done)
	_ = r.ln.SetDeadline(time.Time{})
	for {
		c, err := r.ln.Accept()
		if err != nil {
			if r.isClosed() || errors.Is(err, os.ErrDeadlineExceeded) {
				return // closed, or parked: the parker owns the listener now
			}
			// EMFILE and the like must not leave the port stuck.
			logf("accept %s: %v", r.uid, err)
			time.Sleep(500 * time.Millisecond)
			continue
		}
		r.touch()
		go r.serve(c)
	}
}

func (r *Relay) addConn(rc *relayConn) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	r.conns[r.seq] = rc
	return r.seq
}

func (r *Relay) removeConn(id uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.conns, id)
}

func (r *Relay) serve(c net.Conn) {
	client := &bufferedConn{Conn: c, r: bufio.NewReader(c)}
	var upstream net.Conn
	socks5 := false
	defer func() {
		if upstream != nil {
			upstream.Close()
		}
		c.Close()
	}()
	refuse := func(err error) {
		logf("relay %s refused: %v", r.uid, err)
		_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if socks5 {
			// A SOCKS client expects a SOCKS code, not an HTTP line.
			_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		} else {
			_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		}
	}
	_ = c.SetDeadline(time.Now().Add(60 * time.Second))
	target, socks, err := openTarget(client.r, c)
	socks5 = socks
	if err != nil {
		refuse(err)
		return
	}
	_ = c.SetDeadline(time.Time{})
	account, node := r.pool.current(r.uid)
	if account == nil || node == nil {
		refuse(errors.New("no account"))
		return
	}
	for i := 0; i < 3 && upstream == nil; i++ {
		u, derr := r.pool.dial(account, *node, target)
		if derr == nil {
			upstream = u
			r.pool.noteNodeOK(account, *node)
			break
		}
		var dead *accountDead
		if errors.As(derr, &dead) {
			r.pool.markDead(account, dead.status)
			account, node = r.pool.swap(r.uid, "dead")
			if account == nil || node == nil {
				refuse(errors.New("no spare account"))
				return
			}
			continue
		}
		r.pool.noteNodeFailure(account, *node, derr.Error())
		next := r.pool.nextNode(node.Address)
		if next == nil {
			refuse(derr)
			return
		}
		node = next
		r.pool.setNode(r.uid, *node)
	}
	if upstream == nil {
		refuse(errors.New("no usable account or node"))
		return
	}
	if socks5 {
		_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	} else {
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	}
	conn := &relayConn{client: client, upstream: upstream, email: account.Email}
	now := time.Now().UnixNano()
	conn.lastUp.Store(now)
	conn.lastDown.Store(now)
	id := r.addConn(conn)
	r.pipe(conn)
	r.removeConn(id)
}

func (r *Relay) pipe(rc *relayConn) {
	m := &meter{pool: r.pool, email: rc.email, flushAt: r.pool.opt.MeterFlush}
	idle := r.pool.opt.Idle
	var wg sync.WaitGroup
	wg.Add(2)
	finish := func() {
		rc.client.Close()
		rc.upstream.Close()
		wg.Done()
	}
	go func() {
		defer finish()
		pump(rc.client, rc.upstream, rc.client, idle, func(n int) {
			rc.lastDown.Store(time.Now().UnixNano())
			r.touch()
			m.add(n)
		})
	}()
	func() {
		defer finish()
		pump(rc.upstream, rc.client, rc.upstream, idle, func(n int) {
			rc.lastUp.Store(time.Now().UnixNano())
			r.touch()
			m.add(n)
		})
	}()
	wg.Wait()
	m.flush()
}

// pump copies one direction. A silent direction is dropped only when the
// other direction is silent too, so a long one-way download survives.
func pump(dst io.Writer, src, other net.Conn, idle time.Duration, onRead func(int)) {
	buf := make([]byte, 65536)
	for {
		_ = src.SetReadDeadline(time.Now().Add(idle))
		n, err := src.Read(buf)
		if n > 0 {
			onRead(n)
			_ = other.SetReadDeadline(time.Now().Add(idle))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// meter charges bytes to the account in batches: a pool lock per chunk would
// make every relay queue behind it.
type meter struct {
	mu      sync.Mutex
	pending int
	email   string
	pool    *Pool
	flushAt int
}

func (m *meter) add(n int) {
	m.mu.Lock()
	m.pending += n
	if m.pending < m.flushAt {
		m.mu.Unlock()
		return
	}
	n, m.pending = m.pending, 0
	m.mu.Unlock()
	m.pool.addBytes(m.email, n)
}

func (m *meter) flush() {
	m.mu.Lock()
	n := m.pending
	m.pending = 0
	m.mu.Unlock()
	if n > 0 && m.email != "" {
		m.pool.addBytes(m.email, n)
	}
}

// killIdle drops idle keep-alives, so the next request after a rotate leaves
// through the new node. A connection goes when it carried nothing downstream
// for graceResp and nothing upstream for graceReq.
func (r *Relay) killIdle(graceReq, graceResp time.Duration) {
	now := time.Now().UnixNano()
	before := func(grace time.Duration) int64 { return now - grace.Nanoseconds() }
	r.mu.Lock()
	var drop []*relayConn
	for id, rc := range r.conns {
		if rc.lastDown.Load() < before(graceResp) && rc.lastUp.Load() < before(graceReq) {
			drop = append(drop, rc)
			delete(r.conns, id)
		}
	}
	r.mu.Unlock()
	for _, rc := range drop {
		rc.client.Close()
		rc.upstream.Close()
	}
}

func (r *Relay) isParked() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.parked
}

func (r *Relay) isClosed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closed
}

// park releases the accept loop of a relay that saw no client for ttl. The
// listener stays bound, and the parker brings the loop back on a connection.
func (r *Relay) park(ttl time.Duration) {
	r.mu.Lock()
	if r.closed || r.parked || len(r.conns) > 0 || time.Since(time.Unix(0, r.lastSeen.Load())) < ttl {
		r.mu.Unlock()
		return
	}
	r.parked = true
	done := r.loopDone
	r.mu.Unlock()
	_ = r.ln.SetDeadline(time.Now()) // the loop's Accept answers with a timeout
	<-done                           // one loop at a time
	r.pool.parker.add(r)
}

func (r *Relay) close() {
	r.mu.Lock()
	r.closed = true
	conns := make([]*relayConn, 0, len(r.conns))
	for id, rc := range r.conns {
		conns = append(conns, rc)
		delete(r.conns, id)
	}
	r.mu.Unlock()
	_ = r.ln.Close()
	r.pool.parker.forget(r)
	for _, rc := range conns {
		rc.client.Close()
		rc.upstream.Close()
	}
}

// openTarget reads the client's SOCKS5 CONNECT or HTTP CONNECT request and
// answers the target as "host:port" and whether the client speaks SOCKS5.
func openTarget(br *bufio.Reader, w io.Writer) (string, bool, error) {
	first, err := br.Peek(1)
	if err != nil {
		return "", false, errors.New("client closed")
	}
	if first[0] != 0x05 {
		var head []byte
		for !bytes.Contains(head, []byte("\r\n\r\n")) {
			chunk := make([]byte, 4096)
			n, rerr := br.Read(chunk)
			head = append(head, chunk[:n]...)
			if rerr != nil {
				return "", false, errors.New("client closed")
			}
			if len(head) > maxHead {
				return "", false, errors.New("header too large")
			}
		}
		line, _, _ := strings.Cut(string(head), "\r\n")
		parts := strings.Split(line, " ")
		if len(parts) < 2 {
			return "", false, errors.New("malformed request line")
		}
		if !strings.EqualFold(parts[0], "CONNECT") || !strings.Contains(parts[1], ":") {
			return "", false, errors.New("only CONNECT")
		}
		return parts[1], false, nil
	}
	// The version byte was only peeked; the next one is the method count.
	if _, err := br.Discard(1); err != nil {
		return "", true, errors.New("closed mid-frame")
	}
	count, err := br.ReadByte()
	if err != nil {
		return "", true, errors.New("closed mid-frame")
	}
	if _, err := io.ReadFull(br, make([]byte, int(count))); err != nil {
		return "", true, errors.New("closed mid-frame")
	}
	_, _ = w.Write([]byte{5, 0})
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return "", true, errors.New("closed mid-frame")
	}
	if req[1] != 1 {
		_, _ = w.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", true, errors.New("only CONNECT")
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", true, errors.New("closed mid-frame")
		}
		host = net.IP(b).String()
	case 3:
		n := make([]byte, 1)
		if _, err := io.ReadFull(br, n); err != nil {
			return "", true, errors.New("closed mid-frame")
		}
		b := make([]byte, int(n[0]))
		if _, err := io.ReadFull(br, b); err != nil {
			return "", true, errors.New("closed mid-frame")
		}
		host = string(b)
	default:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", true, errors.New("closed mid-frame")
		}
		host = net.IP(b).String()
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return "", true, errors.New("closed mid-frame")
	}
	// The host goes into the CONNECT line: no control characters.
	if host == "" || strings.ContainsAny(host, "\r\n \t") {
		return "", true, errors.New("bad host")
	}
	return fmt.Sprintf("%s:%d", host, binary.BigEndian.Uint16(pb)), true, nil
}
