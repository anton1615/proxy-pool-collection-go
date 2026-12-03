package front

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// IdleFor counts from the last client byte: an accept and then relay traffic
// each restart the clock, so a port with moving bytes never looks idle.
func TestIdleForTracksAcceptAndRelayTraffic(t *testing.T) {
	back, _, stop := fakeSocks(t, SuccessReply)
	defer stop()
	var now atomic.Int64
	base := time.Now().Add(time.Minute)
	now.Store(base.UnixNano())
	s := &Server{Bind: "127.0.0.1", Now: func() time.Time { return time.Unix(0, now.Load()) }}
	if err := s.Start(func() (Target, error) { return Target{Addr: back, UID: "u9"}, nil }); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if d := s.IdleFor(); d != 0 {
		t.Fatalf("fresh port idle for %v", d)
	}
	now.Store(base.Add(10 * time.Second).UnixNano())
	if d := s.IdleFor(); d != 10*time.Second {
		t.Fatalf("quiet port idle for %v, want 10s", d)
	}
	c, err := net.Dial("tcp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for deadline := time.Now().Add(2 * time.Second); s.IdleFor() != 0; {
		if time.Now().After(deadline) {
			t.Fatalf("accept did not restart the clock: %v", s.IdleFor())
		}
		time.Sleep(time.Millisecond)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	c.Write([]byte{5, 1, 0})
	io.ReadFull(c, make([]byte, 2))
	c.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80})
	io.ReadFull(c, make([]byte, 10))
	for deadline := time.Now().Add(2 * time.Second); s.RelayCount() != 1; {
		if time.Now().After(deadline) {
			t.Fatal("relay not registered")
		}
		time.Sleep(time.Millisecond)
	}
	now.Store(base.Add(15 * time.Second).UnixNano())
	if d := s.IdleFor(); d != 5*time.Second {
		t.Fatalf("quiet relay idle for %v, want 5s", d)
	}
	now.Store(base.Add(18 * time.Second).UnixNano())
	c.Write([]byte("PING"))
	io.ReadFull(c, make([]byte, 4))
	if d := s.IdleFor(); d != 0 {
		t.Fatalf("relay bytes did not restart the clock: %v", d)
	}
	now.Store(base.Add(25 * time.Second).UnixNano())
	if d := s.IdleFor(); d != 7*time.Second {
		t.Fatalf("relay idle for %v, want 7s", d)
	}
}
