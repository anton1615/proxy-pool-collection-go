package urn

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

// socksEchoErr drives one SOCKS5 CONNECT through an urn public port and
// checks the payload comes back from target. A parked port wakes first, so
// the first bytes may wait for the adapter.
func socksEchoErr(proxyAddr, target, payload string) error {
	c, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	host, portS, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	port, _ := strconv.Atoi(portS)
	hb := []byte(host)
	req := append([]byte{5, 1, 0, 3, byte(len(hb))}, hb...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
		return err
	}
	if _, err := c.Write(req); err != nil {
		return err
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil || reply[1] != 0 {
		return fmt.Errorf("reply=%v err=%v", reply, err)
	}
	if _, err := c.Write([]byte(payload)); err != nil {
		return err
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != payload {
		return fmt.Errorf("echo=%q err=%v", got, err)
	}
	return nil
}

func parkState(m *manager, uid string) (parked bool, backend bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inst := m.index[uid]
	return inst.parked, inst.backend != nil
}

func TestIdleAdapterParksAndWakesOnConnect(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	opts.IdleTTL = 2
	m := newTestManager(t, opts)
	srv := startAPI(t, m)
	if code, body, _ := httpGet(t, srv.URL+"/register?uid=idle"); code != 200 {
		t.Fatalf("register = %d %s", code, body)
	}
	m.parkIdle()
	if parked, _ := parkState(m, "idle"); parked {
		t.Fatal("a fresh instance must stay up")
	}
	time.Sleep(100 * time.Millisecond)
	m.opts.IdleTTL = 0.05
	m.parkIdle()
	if parked, backend := parkState(m, "idle"); !parked || backend {
		t.Fatalf("idle instance: parked=%v backend=%v", parked, backend)
	}
	// supervise restarts every instance without a backend, parked or not.
	m.supervise(context.Background())
	if parked, backend := parkState(m, "idle"); !parked || backend {
		t.Fatalf("supervise touched a parked instance: parked=%v backend=%v", parked, backend)
	}
	code, body, _ := httpGet(t, srv.URL+"/status")
	st := decodeJSON[struct {
		Instances []struct {
			Parked       bool `json:"parked"`
			BackendAlive bool `json:"backend_alive"`
		} `json:"instances"`
	}](t, body)
	if code != 200 || len(st.Instances) != 1 || !st.Instances[0].Parked || st.Instances[0].BackendAlive {
		t.Fatalf("status = %d %s", code, body)
	}
	echo := startEcho(t)
	addr := net.JoinHostPort(opts.BindHost, strconv.Itoa(m.getInstance("idle").PublicPort))
	if err := socksEchoErr(addr, echo.Addr().String(), "wake"); err != nil {
		t.Fatal(err)
	}
	if parked, backend := parkState(m, "idle"); parked || !backend {
		t.Fatalf("after a connection: parked=%v backend=%v", parked, backend)
	}
	m.opts.IdleTTL = 2
	m.parkIdle()
	if parked, _ := parkState(m, "idle"); parked {
		t.Fatal("fresh traffic must keep the adapter up")
	}
}

// A relay still moving keeps the adapter up; once it goes quiet for the TTL
// the reaper cuts it and parks.
func TestMovingRelayKeepsAdapterUpAndQuietRelayIsCut(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	m := newTestManager(t, opts)
	srv := startAPI(t, m)
	if code, body, _ := httpGet(t, srv.URL+"/register?uid=busy"); code != 200 {
		t.Fatalf("register = %d %s", code, body)
	}
	inst := m.getInstance("busy")
	echo := startEcho(t)
	c, err := net.DialTimeout("tcp", net.JoinHostPort(opts.BindHost, strconv.Itoa(inst.PublicPort)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	host, portS, _ := net.SplitHostPort(echo.Addr().String())
	port, _ := strconv.Atoi(portS)
	hb := []byte(host)
	req := append([]byte{5, 1, 0, 3, byte(len(hb))}, hb...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	c.Write([]byte{5, 1, 0})
	io.ReadFull(c, make([]byte, 2))
	c.Write(req)
	if _, err := io.ReadFull(c, make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	go func() {
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				c.Write([]byte("x"))
				io.ReadFull(c, make([]byte, 1))
			}
		}
	}()
	m.opts.IdleTTL = 0.3
	deadline := time.Now().Add(400 * time.Millisecond)
	for time.Now().Before(deadline) {
		m.parkIdle()
		if parked, _ := parkState(m, "busy"); parked {
			t.Fatal("a moving relay must keep the adapter up")
		}
		time.Sleep(20 * time.Millisecond)
	}
	close(stop)
	// Let the relay outlive the TTL, then wait for its writer to finish.
	time.Sleep(400 * time.Millisecond)
	m.parkIdle()
	if parked, backend := parkState(m, "busy"); !parked || backend {
		t.Fatalf("quiet relay: parked=%v backend=%v", parked, backend)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("the quiet relay was left open on a parked adapter")
	}
}

func TestFailedWakeStaysParkedAndBacksOff(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	opts.IdleTTL = 0.05
	var mu sync.Mutex
	starts := 0
	opts.Logf = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		if format == "starting urnproxy for %s: %s" {
			starts++
		}
	}
	m := newTestManager(t, opts)
	srv := startAPI(t, m)
	if code, body, _ := httpGet(t, srv.URL+"/register?uid=dead"); code != 200 {
		t.Fatalf("register = %d %s", code, body)
	}
	inst := m.getInstance("dead")
	time.Sleep(100 * time.Millisecond)
	m.parkIdle()
	// The fake adapter exits at once for this provider.
	m.mu.Lock()
	inst.Proxy = "dead-prov"
	m.mu.Unlock()
	addr := net.JoinHostPort(opts.BindHost, strconv.Itoa(inst.PublicPort))
	if err := socksEchoErr(addr, "127.0.0.1:9", "x"); err == nil {
		t.Fatal("a dead adapter answered")
	}
	m.mu.Lock()
	parked, backend, wakeAt := inst.parked, inst.backend != nil, inst.wakeAt
	m.mu.Unlock()
	if !parked || backend || wakeAt <= m.nowFloat() {
		t.Fatalf("failed wake: parked=%v backend=%v wakeAt=%v now=%v", parked, backend, wakeAt, m.nowFloat())
	}
	mu.Lock()
	before := starts
	mu.Unlock()
	if err := socksEchoErr(addr, "127.0.0.1:9", "x"); err == nil {
		t.Fatal("a backed-off adapter answered")
	}
	mu.Lock()
	after := starts
	mu.Unlock()
	if after != before {
		t.Fatalf("backoff ignored: %d starts, then %d", before, after)
	}
	// Past the backoff the same connection path brings it back.
	m.mu.Lock()
	inst.Proxy, inst.wakeAt = "", 0
	m.mu.Unlock()
	echo := startEcho(t)
	if err := socksEchoErr(addr, echo.Addr().String(), "back"); err != nil {
		t.Fatal(err)
	}
	if parked, backend := parkState(m, "dead"); parked || !backend {
		t.Fatalf("after a good wake: parked=%v backend=%v", parked, backend)
	}
}
