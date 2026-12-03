package foxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func parkState(p *Pool, uid string) (parked bool, backend bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	in := p.inst[uid]
	return in.parked, in.backend != nil
}

func TestParkIdleBackendAndWakeOnConnect(t *testing.T) {
	p := newTestPool(t)
	p.opt.FoxyBin = listenBackend(t)
	p.opt.IdleTTL = time.Hour
	in, err := p.register("u", "", "")
	if err != nil {
		t.Fatal(err)
	}
	old := in.backend
	p.parkIdle()
	if parked, _ := parkState(p, "u"); parked {
		t.Fatal("a fresh instance must stay up")
	}
	p.opt.IdleTTL = 10 * time.Millisecond
	time.Sleep(30 * time.Millisecond)
	p.parkIdle()
	parked, backend := parkState(p, "u")
	if !parked || backend {
		t.Fatalf("idle instance: parked=%v backend=%v", parked, backend)
	}
	select {
	case <-old.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("parked backend still running")
	}
	// recoverOnce restarts dead backends; a parked one is not dead.
	p.recoverOnce()
	if parked, backend := parkState(p, "u"); !parked || backend {
		t.Fatalf("recoverOnce touched a parked instance: parked=%v backend=%v", parked, backend)
	}
	rec := httptest.NewRecorder()
	p.route(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
	var st struct {
		Instances []map[string]any `json:"instances"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || len(st.Instances) != 1 {
		t.Fatalf("status=%s err=%v", rec.Body, err)
	}
	if st.Instances[0]["parked"] != true || st.Instances[0]["backend_alive"] != false {
		t.Fatalf("instance=%v", st.Instances[0])
	}
	c, err := net.Dial("tcp", net.JoinHostPort(p.opt.BindHost, strconv.Itoa(in.PublicPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	c.Write([]byte{5, 1, 0})
	io.ReadFull(c, make([]byte, 2))
	c.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80})
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil || !bytes.Equal(reply, []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}) {
		t.Fatalf("socks reply=%v err=%v, want the tunnel", reply, err)
	}
	p.mu.Lock()
	fresh := p.inst["u"].backend
	p.mu.Unlock()
	parked, backend = parkState(p, "u")
	if parked || !backend || fresh == old {
		t.Fatalf("after a connection: parked=%v backend=%v", parked, backend)
	}
	p.opt.IdleTTL = time.Hour
	p.parkIdle()
	if parked, _ := parkState(p, "u"); parked {
		t.Fatal("fresh traffic must keep the backend up")
	}
}

func TestFailedWakeStaysParkedAndBacksOff(t *testing.T) {
	p := newTestPool(t)
	in := &Instance{UID: "u", Tokens: []string{"t1"}, PublicPort: 20001, InternalPort: 30001}
	p.mu.Lock()
	p.inst["u"] = in
	in.parked = true
	p.mu.Unlock()

	if p.wake(in) {
		t.Fatal("wake succeeded with a backend that exits at once")
	}
	p.mu.Lock()
	parked, fails, until := in.parked, in.wakeFails, in.wakeAt
	p.mu.Unlock()
	if !parked || fails != 1 || !until.After(time.Now()) {
		t.Fatalf("failed wake: parked=%v fails=%d until=%v", parked, fails, until)
	}
	p.opt.FoxyBin = listenBackend(t)
	if p.wake(in) {
		t.Fatal("wake ignored its backoff")
	}
	p.mu.Lock()
	in.wakeAt = time.Time{}
	p.mu.Unlock()
	if !p.wake(in) {
		t.Fatal("wake after the backoff failed")
	}
	if parked, backend := parkState(p, "u"); parked || !backend {
		t.Fatalf("after a good wake: parked=%v backend=%v", parked, backend)
	}
}
