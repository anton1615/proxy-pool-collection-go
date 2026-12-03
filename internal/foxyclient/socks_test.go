package foxyclient

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

type fakeSocksPool struct {
	targets chan string
	fail    bool
}

func (p *fakeSocksPool) OpenStream(host string, port int, _ string) (tunnelStream, error) {
	p.targets <- net.JoinHostPort(host, strconv.Itoa(port))
	if p.fail {
		return nil, errors.New("upstream unavailable")
	}
	a, b := net.Pipe()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, err := b.Read(buf)
			if n > 0 {
				if _, werr := b.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		_ = b.Close()
	}()
	return &pipeTunnel{Conn: a}, nil
}

type pipeTunnel struct{ net.Conn }

func (p *pipeTunnel) CloseWrite() error { return nil }

func startTestSocks(t *testing.T, pool socksPool) *socksServer {
	t.Helper()
	s, err := newSocksServer("127.0.0.1:0", pool, 0, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	go s.serve()
	t.Cleanup(s.close)
	return s
}

func dialSocks(t *testing.T, addr string, methods []byte) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	greeting := append([]byte{socksVersion, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		t.Fatal(err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		t.Fatal(err)
	}
	if resp[1] != socksAuthNoAuth {
		t.Fatalf("auth method = %#x", resp[1])
	}
	return conn
}

func sendConnect(t *testing.T, conn net.Conn, atyp byte, addr []byte, port int) byte {
	t.Helper()
	req := []byte{socksVersion, socksCmdConnect, 0x00, atyp}
	req = append(req, addr...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	req = append(req, pb[:]...)
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	return readReply(t, conn)
}

func readReply(t *testing.T, conn net.Conn) byte {
	t.Helper()
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if head[0] != socksVersion {
		t.Fatalf("reply version = %#x", head[0])
	}
	switch head[3] {
	case socksAtypIPv4:
		var b [4]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			t.Fatal(err)
		}
	case socksAtypIPv6:
		var b [16]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			t.Fatal(err)
		}
	case socksAtypDomain:
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(conn, b); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("reply atyp = %#x", head[3])
	}
	var pb [2]byte
	if _, err := io.ReadFull(conn, pb[:]); err != nil {
		t.Fatal(err)
	}
	return head[1]
}

func TestSocksIPv4Echo(t *testing.T) {
	pool := &fakeSocksPool{targets: make(chan string, 1)}
	s := startTestSocks(t, pool)
	conn := dialSocks(t, s.addr().String(), []byte{socksAuthNoAuth})
	if rep := sendConnect(t, conn, socksAtypIPv4, []byte{1, 2, 3, 4}, 80); rep != socksRepSucceeded {
		t.Fatalf("reply = %#x", rep)
	}
	if target := <-pool.targets; target != "1.2.3.4:80" {
		t.Fatalf("target = %q", target)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "ping" {
		t.Fatalf("echo = %q", got)
	}
}

func TestSocksDomainAndIPv6Targets(t *testing.T) {
	pool := &fakeSocksPool{targets: make(chan string, 2)}
	s := startTestSocks(t, pool)
	conn := dialSocks(t, s.addr().String(), []byte{socksAuthNoAuth})
	domain := append([]byte{byte(len("example.test"))}, []byte("example.test")...)
	if rep := sendConnect(t, conn, socksAtypDomain, domain, 443); rep != socksRepSucceeded {
		t.Fatalf("reply = %#x", rep)
	}
	if target := <-pool.targets; target != "example.test:443" {
		t.Fatalf("target = %q", target)
	}

	conn2 := dialSocks(t, s.addr().String(), []byte{socksAuthNoAuth})
	ip := net.ParseIP("::1").To16()
	if rep := sendConnect(t, conn2, socksAtypIPv6, ip, 8080); rep != socksRepSucceeded {
		t.Fatalf("reply = %#x", rep)
	}
	if target := <-pool.targets; target != "[::1]:8080" {
		t.Fatalf("target = %q", target)
	}
}

func TestSocksFailureReplies(t *testing.T) {
	pool := &fakeSocksPool{targets: make(chan string, 4)}
	s := startTestSocks(t, pool)

	// Unsupported command.
	conn := dialSocks(t, s.addr().String(), []byte{socksAuthNoAuth})
	req := []byte{socksVersion, 0x02, 0x00, socksAtypIPv4, 1, 2, 3, 4, 0, 80}
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	if rep := readReply(t, conn); rep != socksRepCmdNotSupported {
		t.Fatalf("cmd reply = %#x", rep)
	}

	// Unsupported address type.
	conn2 := dialSocks(t, s.addr().String(), []byte{socksAuthNoAuth})
	req2 := []byte{socksVersion, socksCmdConnect, 0x00, 0x09}
	if _, err := conn2.Write(req2); err != nil {
		t.Fatal(err)
	}
	if rep := readReply(t, conn2); rep != socksRepAtypNotSupport {
		t.Fatalf("atyp reply = %#x", rep)
	}

	// No acceptable auth method.
	failConn, err := net.Dial("tcp", s.addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer failConn.Close()
	_ = failConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := failConn.Write([]byte{socksVersion, 1, 0x02}); err != nil {
		t.Fatal(err)
	}
	var auth [2]byte
	if _, err := io.ReadFull(failConn, auth[:]); err != nil {
		t.Fatal(err)
	}
	if auth[1] != socksAuthNoAcceptable {
		t.Fatalf("auth reply = %#x", auth[1])
	}

	// Upstream open failure.
	failing := startTestSocks(t, &fakeSocksPool{targets: make(chan string, 1), fail: true})
	conn3 := dialSocks(t, failing.addr().String(), []byte{socksAuthNoAuth})
	if rep := sendConnect(t, conn3, socksAtypIPv4, []byte{9, 9, 9, 9}, 443); rep != socksRepGeneralFailure {
		t.Fatalf("failure reply = %#x", rep)
	}
}
