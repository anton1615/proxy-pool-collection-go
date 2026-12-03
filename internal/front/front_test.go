package front

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/anton1615/proxy-pool-collection-go/internal/eventlog"
)

// socksBackend answers one standard SOCKS5 session on c with reply, then
// echoes: the greeting gets its own 2-byte reply before the request, like the
// real foxyvpn backend.
func socksBackend(c net.Conn, reply []byte, targets chan<- string) {
	defer c.Close()
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil || head[0] != 5 {
		return
	}
	if _, err := io.ReadFull(c, make([]byte, int(head[1]))); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 4) // VER CMD RSV ATYP
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	var target string
	switch req[3] {
	case 1:
		b := make([]byte, 6)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		target = net.JoinHostPort(net.IP(b[:4]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(b[4:]))))
	case 3:
		n := make([]byte, 1)
		if _, err := io.ReadFull(c, n); err != nil {
			return
		}
		b := make([]byte, int(n[0])+2)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		target = net.JoinHostPort(string(b[:len(b)-2]), strconv.Itoa(int(binary.BigEndian.Uint16(b[len(b)-2:]))))
	}
	if targets != nil {
		targets <- target
	}
	if _, err := c.Write(reply); err != nil {
		return
	}
	io.Copy(c, c)
}

// fakeSocks is a standard SOCKS5 backend; targets receives every host:port it
// is asked for.
func fakeSocks(t *testing.T, reply []byte) (string, chan string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	targets := make(chan string, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go socksBackend(c, reply, targets)
		}
	}()
	return ln.Addr().String(), targets, func() { ln.Close() }
}

func startFront(t *testing.T, target func() (Target, error)) (*Server, *eventlog.Log, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "events.jsonl")
	log, err := eventlog.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Bind: "127.0.0.1", Log: log, Every: time.Millisecond}
	if err := s.Start(target); err != nil {
		t.Fatalf("start: %v", err)
	}
	return s, log, path
}

func TestSOCKS5RelayEcho(t *testing.T) {
	back, _, stop := fakeSocks(t, SuccessReply)
	defer stop()
	s, _, _ := startFront(t, func() (Target, error) {
		return Target{Addr: back, UID: "u1", Backend: "b1"}, nil
	})
	defer s.Close()
	c, err := net.Dial("tcp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte{5, 1, 0})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil || !bytes.Equal(greet, []byte{5, 0}) {
		t.Fatalf("greet=%v err=%v", greet, err)
	}
	c.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80})
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatalf("reply: %v", err)
	}
	if !bytes.Equal(reply, SuccessReply) {
		t.Fatalf("reply=%v", reply)
	}
	c.Write([]byte("PING"))
	got := make([]byte, 4)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "PING" {
		t.Fatalf("echo=%q err=%v", got, err)
	}
}

func TestHTTPConnectRelayEcho(t *testing.T) {
	back, targets, stop := fakeSocks(t, SuccessReply)
	defer stop()
	s, _, _ := startFront(t, func() (Target, error) {
		return Target{Addr: back, UID: "u2", Backend: "b2"}, nil
	})
	defer s.Close()
	c, err := net.Dial("tcp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"))
	resp := make([]byte, 39)
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatalf("resp: %v", err)
	}
	if string(resp) != "HTTP/1.1 200 Connection Established\r\n\r\n" {
		t.Fatalf("resp=%q", resp)
	}
	if got := <-targets; got != "example.com:443" {
		t.Fatalf("backend asked for %q, want example.com:443", got)
	}
	c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	buf := make([]byte, 18)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "GET / HTTP/1.1\r\n\r\n" {
		t.Fatalf("echo=%q err=%v", buf, err)
	}
}

// A backend that refuses must reach the client as the fixed failure reply and
// the events as refused:<code>, as in the Python front.
func TestBackendRefusedFailsSocks(t *testing.T) {
	back, _, stop := fakeSocks(t, []byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
	defer stop()
	s, _, logPath := startFront(t, func() (Target, error) {
		return Target{Addr: back, UID: "u4", Backend: "b4"}, nil
	})
	defer s.Close()
	c, err := net.Dial("tcp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte{5, 1, 0})
	io.ReadFull(c, make([]byte, 2))
	c.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80})
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil || !bytes.Equal(reply, FailReply) {
		t.Fatalf("reply=%v err=%v", reply, err)
	}
	s.Flush(Target{UID: "u4", Backend: "b4"})
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("refused:1")) {
		t.Fatalf("events=%s", data)
	}
}

func TestNotProxyGets405AndLabel(t *testing.T) {
	s, _, logPath := startFront(t, func() (Target, error) { return Target{Addr: "127.0.0.1:1"}, nil })
	defer s.Close()
	c, err := net.Dial("tcp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("hello\n"))
	buf := make([]byte, 12)
	io.ReadFull(c, buf)
	if !bytes.HasPrefix(buf, []byte("HTTP/1.1 405")) {
		t.Fatalf("resp=%q", buf)
	}
	s.Flush(Target{UID: "u", Backend: "b"})
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("not_proxy")) {
		t.Fatalf("events=%s", data)
	}
}

func TestKillIdleClosesTunnel(t *testing.T) {
	back, _, stop := fakeSocks(t, SuccessReply)
	defer stop()
	s, _, _ := startFront(t, func() (Target, error) { return Target{Addr: back, UID: "u3"}, nil })
	defer s.Close()
	c, err := net.Dial("tcp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte{5, 1, 0})
	io.ReadFull(c, make([]byte, 2))
	c.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80})
	io.ReadFull(c, make([]byte, 10))
	time.Sleep(5 * time.Millisecond)
	if n := s.KillIdle(time.Millisecond, time.Millisecond); n != 1 {
		t.Fatalf("killed=%d want 1", n)
	}
}
