// Package front serves one public port for a pool client. It accepts SOCKS5
// or HTTP CONNECT, dials the instance's current backend, and relays bytes.
package front

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/anton1615/proxy-pool-collection-go/internal/eventlog"
)

// Failure labels are part of the frozen events contract (R7).
const (
	FailGreetTimeout     = "greet_timeout"
	FailBackendLost      = "backend_lost"
	FailGreetBad         = "greet_bad"
	FailHostTooLong      = "host_too_long"
	FailConnectTimeout   = "connect_timeout"
	FailClientSilent     = "client_silent"
	FailClientGone       = "client_gone"
	FailSocks5Handshake  = "socks5_handshake_failed"
	FailConnectHandshake = "connect_handshake_failed"
	FailNotProxy         = "not_proxy"
	FailNoUpstreamData   = "no_upstream_data"
)

var (
	// SuccessReply is the SOCKS5 success the Python front sends.
	SuccessReply = []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	// FailReply is the fixed SOCKS5 failure (REP=5) reply.
	FailReply = []byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0}
)

// Target is the backend for an accepted connection.
type Target struct {
	Addr    string
	UID     string
	Backend string
}

// Server is one public front port.
type Server struct {
	Bind  string
	Port  int
	Log   *eventlog.Log
	Now   func() time.Time
	Every time.Duration

	DialTimeout     time.Duration
	ClientTimeout   time.Duration
	SOCKSReplyLimit time.Duration
	BufferSize      int

	ln   net.Listener
	mu   sync.Mutex
	reqs []*relay
	wg   sync.WaitGroup
	stop chan struct{}
	once sync.Once

	accepted atomic.Int64
	bridged  atomic.Int64
	lastIn   atomic.Int64
	fails    map[string]int
	failMu   sync.Mutex
	lastEmit time.Time
}

type relay struct {
	up, down     atomic.Int64
	lastUp       atomic.Int64
	lastDown     atomic.Int64
	remote, back net.Conn
	closed       atomic.Bool
}

// Start binds and serves until Close.
func (s *Server) Start(target func() (Target, error)) error {
	ln, err := net.Listen("tcp", net.JoinHostPort(s.Bind, strconv.Itoa(s.Port)))
	if err != nil {
		return err
	}
	s.ln = ln
	if s.stop == nil {
		s.stop = make(chan struct{})
	}
	if s.fails == nil {
		s.fails = map[string]int{}
	}
	if s.Now == nil {
		s.Now = time.Now
	}
	if s.Every <= 0 {
		s.Every = 60 * time.Second
	}
	if s.DialTimeout <= 0 {
		s.DialTimeout = 20 * time.Second
	}
	if s.ClientTimeout <= 0 {
		s.ClientTimeout = 60 * time.Second
	}
	if s.SOCKSReplyLimit <= 0 {
		s.SOCKSReplyLimit = 25 * time.Second
	}
	if s.BufferSize <= 0 {
		s.BufferSize = 64 * 1024
	}
	s.lastIn.Store(s.Now().UnixNano())
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case <-s.stop:
					return
				default:
					continue
				}
			}
			s.lastIn.Store(s.Now().UnixNano())
			s.accepted.Add(1)
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.serve(conn, target)
			}()
		}
	}()
	return nil
}

// Addr returns the bound address.
func (s *Server) Addr() string {
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// Close stops accepting and closes every live relay.
func (s *Server) Close() error {
	s.once.Do(func() {
		if s.stop != nil {
			close(s.stop)
		}
		if s.ln != nil {
			s.ln.Close()
		}
		s.mu.Lock()
		for _, r := range s.reqs {
			r.close()
		}
		s.mu.Unlock()
	})
	s.wg.Wait()
	return nil
}

// KillIdle closes relays idle longer than the graces.
func (s *Server) KillIdle(reqGrace, respGrace time.Duration) int {
	now := s.Now()
	n := 0
	s.mu.Lock()
	live := s.reqs[:0]
	for _, r := range s.reqs {
		reqIdle := now.Sub(time.Unix(0, r.lastUp.Load()))
		respIdle := now.Sub(time.Unix(0, r.lastDown.Load()))
		if reqIdle >= reqGrace && respIdle >= respGrace {
			r.close()
			n++
		} else {
			live = append(live, r)
		}
	}
	s.reqs = live
	s.mu.Unlock()
	return n
}

// RelayCount is the number of live tunnels on this port.
func (s *Server) RelayCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reqs)
}

// IdleFor reports how long the port has seen no client: no accept and no
// relay byte in either direction.
func (s *Server) IdleFor() time.Duration {
	last := s.lastIn.Load()
	s.mu.Lock()
	for _, r := range s.reqs {
		for _, stamp := range [2]int64{r.lastUp.Load(), r.lastDown.Load()} {
			if stamp > last {
				last = stamp
			}
		}
	}
	s.mu.Unlock()
	return s.Now().Sub(time.Unix(0, last))
}

// FailCounts returns the accumulated failure map (per-port delta window).
func (s *Server) FailCounts() map[string]int {
	s.failMu.Lock()
	defer s.failMu.Unlock()
	out := make(map[string]int, len(s.fails))
	for k, v := range s.fails {
		out[k] = v
	}
	return out
}

func (s *Server) fail(label string) {
	if label == "" {
		return
	}
	s.failMu.Lock()
	s.fails[label]++
	s.failMu.Unlock()
}

// Flush emits one summary when the window elapsed and failures exist.
func (s *Server) Flush(target Target) {
	s.failMu.Lock()
	if len(s.fails) == 0 || s.Now().Sub(s.lastEmit) < s.Every {
		s.failMu.Unlock()
		return
	}
	fails := s.fails
	s.fails = map[string]int{}
	s.lastEmit = s.Now()
	accepted := s.accepted.Swap(0)
	bridged := s.bridged.Swap(0)
	s.failMu.Unlock()
	if s.Log != nil {
		s.Log.Emit("front", map[string]any{
			"uid": target.UID, "port": s.Port, "backend": target.Backend,
			"accepted": accepted, "bridged": bridged, "fail": fails,
		})
	}
}

func (s *Server) serve(conn net.Conn, target func() (Target, error)) {
	tgt, err := target()
	if err != nil || tgt.Addr == "" {
		s.fail(FailBackendLost)
		conn.Close()
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(s.Now().Add(s.ClientTimeout))
	br := bufio.NewReaderSize(conn, 8192)
	first, err := br.ReadByte()
	if err != nil {
		s.fail(classifyReadErr(err, FailClientSilent))
		return
	}
	var back net.Conn
	switch {
	case first == 0x05:
		back, err = s.socks(conn, br, tgt)
	case first == 'C' || first == 'c':
		back, err = s.connect(conn, br, tgt, first)
	default:
		s.fail(FailNotProxy)
		if _, werr := conn.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")); werr != nil {
			return
		}
		return
	}
	if err != nil || back == nil {
		return
	}
	defer back.Close()
	_ = conn.SetDeadline(time.Time{})
	s.pipe(conn, br, back, tgt)
}

func (s *Server) socks(conn net.Conn, br *bufio.Reader, tgt Target) (net.Conn, error) {
	// Greeting: VER NMETHODS METHODS...
	n, err := br.ReadByte()
	if err != nil {
		s.fail(FailSocks5Handshake)
		return nil, err
	}
	methods := make([]byte, int(n))
	if _, err := io.ReadFull(br, methods); err != nil {
		s.fail(FailSocks5Handshake)
		return nil, err
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return nil, err
	}
	// Request: VER CMD RSV ATYP DST.ADDR DST.PORT
	head := make([]byte, 4)
	if _, err := io.ReadFull(br, head); err != nil {
		s.fail(classifyReadErr(err, FailClientGone))
		return nil, err
	}
	if head[0] != 5 || head[1] != 1 {
		s.fail(FailGreetBad)
		return nil, errors.New("bad socks request")
	}
	host, port, err := readAddr(br, head[3])
	if err != nil {
		s.fail(FailGreetBad)
		return nil, err
	}
	if len(host) > 255 {
		s.fail(FailHostTooLong)
		return nil, errors.New("host too long")
	}
	back, label := s.dial(tgt)
	if back == nil {
		s.fail(label)
		if _, werr := conn.Write(FailReply); werr != nil {
			return nil, werr
		}
		return nil, errors.New(label)
	}
	if err := socks5Dial(back, host, port, s.SOCKSReplyLimit); err != nil {
		// Python answers every inner failure with the fixed REP=5 reply.
		s.fail(err.Error())
		back.Close()
		if _, werr := conn.Write(FailReply); werr != nil {
			return nil, werr
		}
		return nil, err
	}
	if _, err := conn.Write(SuccessReply); err != nil {
		back.Close()
		return nil, err
	}
	return back, nil
}

func (s *Server) connect(conn net.Conn, br *bufio.Reader, tgt Target, first byte) (net.Conn, error) {
	head, leftover, err := readHeader(br, 8*1024)
	if err == nil {
		head = string(first) + head
	}
	if err != nil {
		s.fail(classifyReadErr(err, FailClientSilent))
		return nil, err
	}
	if !strings.HasPrefix(strings.ToUpper(head), "CONNECT ") {
		s.fail(FailNotProxy)
		return nil, errors.New("not connect")
	}
	host, port, ok := connectTarget(head)
	if !ok {
		s.fail(FailConnectHandshake)
		return nil, errors.New("bad connect target")
	}
	back, label := s.dial(tgt)
	if back == nil {
		s.fail(label)
		if _, werr := conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")); werr != nil {
			return nil, werr
		}
		return nil, errors.New(label)
	}
	if err := socks5Dial(back, host, port, s.SOCKSReplyLimit); err != nil {
		s.fail(err.Error())
		back.Close()
		if _, werr := conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")); werr != nil {
			return nil, werr
		}
		return nil, err
	}
	if len(leftover) > 0 {
		if _, err := back.Write(leftover); err != nil {
			back.Close()
			return nil, err
		}
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		back.Close()
		return nil, err
	}
	return back, nil
}

func (s *Server) dial(tgt Target) (net.Conn, string) {
	back, err := net.DialTimeout("tcp", tgt.Addr, s.DialTimeout)
	if err != nil {
		if isTimeout(err) {
			return nil, FailConnectTimeout
		}
		return nil, FailBackendLost
	}
	return back, ""
}

func (s *Server) pipe(conn net.Conn, br *bufio.Reader, back net.Conn, tgt Target) {
	r := &relay{remote: conn, back: back}
	now := s.Now().UnixNano()
	r.lastUp.Store(now)
	r.lastDown.Store(now)
	s.mu.Lock()
	s.reqs = append(s.reqs, r)
	s.mu.Unlock()
	bufSize := s.BufferSize
	var wg sync.WaitGroup
	wg.Add(2)
	copy := func(dst net.Conn, src io.Reader, up bool) {
		defer wg.Done()
		buf := make([]byte, bufSize)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
				if up {
					r.up.Add(int64(n))
					r.lastUp.Store(s.Now().UnixNano())
				} else {
					r.down.Add(int64(n))
					r.lastDown.Store(s.Now().UnixNano())
				}
			}
			if err != nil {
				break
			}
		}
		r.close()
	}
	go copy(back, br, true)
	go copy(conn, back, false)
	wg.Wait()
	s.bridged.Add(1)
	if r.up.Load() == 0 && r.down.Load() > 0 {
		s.fail(FailNoUpstreamData)
	}
	s.mu.Lock()
	for i, x := range s.reqs {
		if x == r {
			s.reqs = append(s.reqs[:i], s.reqs[i+1:]...)
			break
		}
	}
	s.mu.Unlock()
}

func (r *relay) close() {
	if r.closed.Swap(true) {
		return
	}
	r.remote.Close()
	r.back.Close()
}

func classifyReadErr(err error, fallback string) string {
	if err == nil {
		return ""
	}
	if isTimeout(err) {
		return FailGreetTimeout
	}
	return fallback
}

func isTimeout(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return false
}

// handshakeError is a failed inner SOCKS5 handshake; label is its event reason.
type handshakeError struct{ label string }

func (e *handshakeError) Error() string { return e.label }

// socks5Dial drives the backend's inner SOCKS5 handshake like the Python
// front: greeting and its 2-byte reply, then the request and its 10-byte reply.
func socks5Dial(back net.Conn, host string, port uint16, limit time.Duration) error {
	_ = back.SetDeadline(time.Now().Add(limit))
	defer back.SetDeadline(time.Time{})
	if _, err := back.Write([]byte{5, 1, 0}); err != nil {
		return &handshakeError{label: FailBackendLost}
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(back, greet); err != nil {
		return &handshakeError{label: replyLabel(err, FailGreetTimeout)}
	}
	if greet[0] != 5 {
		return &handshakeError{label: FailGreetBad}
	}
	if _, err := back.Write(append([]byte{5, 1, 0}, encodeAddr(host, port)...)); err != nil {
		return &handshakeError{label: FailBackendLost}
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(back, reply); err != nil {
		return &handshakeError{label: replyLabel(err, FailConnectTimeout)}
	}
	if reply[1] != 0 {
		return &handshakeError{label: "refused:" + strconv.Itoa(int(reply[1]))}
	}
	return nil
}

func replyLabel(err error, timeout string) string {
	if isTimeout(err) {
		return timeout
	}
	return FailBackendLost
}

// connectTarget parses the host:port of a CONNECT request line.
func connectTarget(head string) (string, uint16, bool) {
	parts := strings.Fields(strings.SplitN(head, "\r\n", 2)[0])
	if len(parts) < 2 {
		return "", 0, false
	}
	host, portS, err := net.SplitHostPort(parts[1])
	if err != nil {
		return "", 0, false
	}
	port, err := strconv.ParseUint(portS, 10, 16)
	if err != nil {
		return "", 0, false
	}
	return host, uint16(port), true
}

func readAddr(br *bufio.Reader, atyp byte) (string, uint16, error) {
	switch atyp {
	case 1:
		b := make([]byte, 6)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", 0, err
		}
		return net.IP(b[:4]).String(), binary.BigEndian.Uint16(b[4:]), nil
	case 3:
		n, err := br.ReadByte()
		if err != nil {
			return "", 0, err
		}
		b := make([]byte, int(n)+2)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", 0, err
		}
		return string(b[:n]), binary.BigEndian.Uint16(b[n:]), nil
	case 4:
		b := make([]byte, 18)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", 0, err
		}
		return net.IP(b[:16]).String(), binary.BigEndian.Uint16(b[16:]), nil
	default:
		return "", 0, fmt.Errorf("bad atyp %d", atyp)
	}
}

func encodeAddr(host string, port uint16) []byte {
	ip := net.ParseIP(host)
	var out []byte
	if ip4 := ip.To4(); ip4 != nil {
		out = append([]byte{1}, ip4...)
	} else if ip != nil {
		out = append([]byte{4}, ip.To16()...)
	} else {
		out = append([]byte{3, byte(len(host))}, host...)
	}
	return append(out, byte(port>>8), byte(port))
}

func readHeader(br *bufio.Reader, max int) (string, []byte, error) {
	var b strings.Builder
	for b.Len() < max {
		line, err := br.ReadString('\n')
		if err != nil {
			return "", nil, err
		}
		b.WriteString(line)
		if line == "\r\n" || line == "\n" {
			rest := make([]byte, br.Buffered())
			if rest != nil {
				if _, err := io.ReadFull(br, rest); err != nil {
					return "", nil, err
				}
			}
			return b.String(), rest, nil
		}
	}
	return "", nil, errors.New("header too long")
}

// Stats returns the accepted and bridged counters since start.
func (s *Server) Stats() (int64, int64) {
	return s.accepted.Load(), s.bridged.Load()
}
