package urn

import (
	"bufio"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func startEcho(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln
}

// socksBackend is a minimal SOCKS5 server the front can dial. fail makes every
// CONNECT answer REP=5.
type socksBackend struct {
	ln      net.Listener
	fail    bool
	mu      sync.Mutex
	targets []string
}

func startSocksBackend(t *testing.T, fail bool) *socksBackend {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &socksBackend{ln: ln, fail: fail}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go b.handle(conn)
		}
	}()
	return b
}

func (b *socksBackend) addr() string { return b.ln.Addr().String() }

func (b *socksBackend) lastTarget() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.targets) == 0 {
		return ""
	}
	return b.targets[len(b.targets)-1]
}

func (b *socksBackend) handle(conn net.Conn) {
	defer conn.Close()
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 1:
		raw := make([]byte, 4)
		if _, err := io.ReadFull(conn, raw); err != nil {
			return
		}
		host = net.IP(raw).String()
	case 3:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return
		}
		name := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(conn, name); err != nil {
			return
		}
		host = string(name)
	default:
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return
	}
	port := int(portBuf[0])<<8 | int(portBuf[1])
	b.mu.Lock()
	b.targets = append(b.targets, net.JoinHostPort(host, strconv.Itoa(port)))
	b.mu.Unlock()
	if b.fail {
		_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	upstream, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 3*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, conn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, upstream); done <- struct{}{} }()
	<-done
	_ = conn.Close()
	_ = upstream.Close()
	<-done
}

func startFront(t *testing.T, bridge bool, backend string) *Front {
	t.Helper()
	front := newFront("127.0.0.1", freePort(t), bridge)
	if err := front.start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(front.close)
	front.pointAt(backend)
	return front
}

func dialFront(t *testing.T, front *Front) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(front.port)), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func socksConnect(t *testing.T, conn net.Conn, host string, port int) []byte {
	t.Helper()
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("greeting reply: %v", err)
	}
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 10)
	if _, err := io.ReadFull(conn, out); err != nil {
		t.Fatalf("connect reply: %v", err)
	}
	return out
}

func TestFrontSOCKS5EndToEnd(t *testing.T) {
	echo := startEcho(t)
	backend := startSocksBackend(t, false)
	front := startFront(t, true, backend.addr())
	conn := dialFront(t, front)

	echoPort := echo.Addr().(*net.TCPAddr).Port
	reply := socksConnect(t, conn, "127.0.0.1", echoPort)
	if reply[1] != 0 {
		t.Fatalf("front reply: %v", reply)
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
	waitFor(t, 2*time.Second, "relay registration", func() bool {
		return front.relayCount(backend.addr()) == 1 && front.totalRelays() == 1
	})
	_ = conn.Close()
	waitFor(t, 2*time.Second, "relay cleanup", func() bool { return front.totalRelays() == 0 })
}

func TestFrontHTTPConnectWithLeftover(t *testing.T) {
	echo := startEcho(t)
	backend := startSocksBackend(t, false)
	front := startFront(t, true, backend.addr())
	conn := dialFront(t, front)

	echoPort := echo.Addr().(*net.TCPAddr).Port
	req := "CONNECT 127.0.0.1:" + strconv.Itoa(echoPort) + " HTTP/1.1\r\nHost: x\r\n\r\nping"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	status, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if status != "HTTP/1.1 200 Connection Established\r\n" {
		t.Fatalf("status line: %q", status)
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(reader, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "ping" {
		t.Fatalf("leftover echo = %q", got)
	}
	if backend.lastTarget() != "127.0.0.1:"+strconv.Itoa(echoPort) {
		t.Fatalf("adapter target = %q", backend.lastTarget())
	}
}

func TestFrontHTTPOtherMethod405(t *testing.T) {
	backend := startSocksBackend(t, false)
	front := startFront(t, true, backend.addr())
	conn := dialFront(t, front)
	if _, err := conn.Write([]byte("X")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(buf[:n]), "405 Method Not Allowed") {
		t.Fatalf("reply = %q", buf[:n])
	}
}

func TestFrontSocksFailureReply(t *testing.T) {
	backend := startSocksBackend(t, true)
	front := startFront(t, true, backend.addr())
	conn := dialFront(t, front)
	reply := socksConnect(t, conn, "127.0.0.1", 443)
	if reply[0] != 5 || reply[1] != 5 {
		t.Fatalf("failure reply = %v", reply)
	}
}

func TestFrontKillIdleSemantics(t *testing.T) {
	echo := startEcho(t)
	backend := startSocksBackend(t, false)
	front := startFront(t, true, backend.addr())
	conn := dialFront(t, front)
	echoPort := echo.Addr().(*net.TCPAddr).Port
	if reply := socksConnect(t, conn, "127.0.0.1", echoPort); reply[1] != 0 {
		t.Fatalf("reply: %v", reply)
	}
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	// Fresh traffic protects an idle relay: response grace 5 s, request grace
	// just satisfied.
	if killed := front.killIdle(backend.addr(), 0, 5*time.Second); killed != 0 {
		t.Fatalf("fresh relay killed: %d", killed)
	}
	if killed := front.killIdle(backend.addr(), 5*time.Second, 0); killed != 0 {
		t.Fatalf("relay with recent request traffic killed: %d", killed)
	}
	time.Sleep(80 * time.Millisecond)
	if killed := front.killIdle(backend.addr(), 0, 50*time.Millisecond); killed != 1 {
		t.Fatalf("idle relay not killed: %d", killed)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("client connection still open after killIdle")
	}
}

func TestFrontRoarProfileRelaysRawBytes(t *testing.T) {
	echo := startEcho(t)
	front := startFront(t, false, echo.Addr().String())
	conn := dialFront(t, front)
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello" {
		t.Fatalf("raw relay = %q", got)
	}
	waitFor(t, 2*time.Second, "roar relay", func() bool { return front.totalRelays() == 1 })
}
