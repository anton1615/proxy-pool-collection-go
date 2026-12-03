package ws

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// connectOnce opens one connection to a relay port and returns once the relay
// closed it, which for a parked node is after the wake attempt finished.
func connectOnce(t *testing.T, addr string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	_, _ = io.Copy(io.Discard, c)
}

// registerNode registers one node with two accounts and returns its runtime
// node and public port.
func registerNode(t *testing.T, srv *Server, uid string) (*runtimeNode, int) {
	t.Helper()
	writeAccount(t, srv.opt.Base, "u1")
	srv.ingestInbox()
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/register?uid="+uid+"&country=US", nil))
	if rec.Code != 200 {
		t.Fatalf("register=%d %s", rec.Code, rec.Body)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	return srv.nodes[uid], srv.st.Nodes[uid].PublicPort
}

// nodeState reads a node's park bookkeeping under the server lock.
func nodeState(srv *Server, uid string) (parked, tunnel bool, target, slot int) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	n := srv.nodes[uid]
	if n.cur != nil {
		tunnel = true
	}
	return n.parked, tunnel, int(n.relay.target.Load()), n.slot
}

func TestIdleTunnelParksAndWakesOnConnect(t *testing.T) {
	srv, _ := testServer(t)
	n, public := registerNode(t, srv, "n1")
	srv.mu.Lock()
	slot := n.cur.Slot
	srv.mu.Unlock()

	srv.opt.IdleTTL = time.Hour
	srv.parkIdle()
	if parked, _, _, _ := nodeState(srv, "n1"); parked {
		t.Fatal("a fresh node must stay up")
	}
	srv.opt.IdleTTL = 10 * time.Millisecond
	time.Sleep(30 * time.Millisecond)
	srv.parkIdle()
	parked, tunnel, target, pslot := nodeState(srv, "n1")
	if !parked || tunnel || target != 0 || pslot != slot {
		t.Fatalf("idle node: parked=%v tunnel=%v target=%d slot=%d, want slot %d", parked, tunnel, target, pslot, slot)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
	var st struct {
		Nodes []map[string]any `json:"nodes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || len(st.Nodes) != 1 {
		t.Fatalf("status=%s err=%v", rec.Body, err)
	}
	if st.Nodes[0]["parked"] != true || st.Nodes[0]["up"] != false {
		t.Fatalf("node=%v", st.Nodes[0])
	}
	// superviseOnce reprovisions every node without a tunnel, parked or not.
	srv.mu.Lock()
	next := srv.st.NextSlot
	srv.mu.Unlock()
	srv.superviseOnce()
	srv.mu.Lock()
	next2 := srv.st.NextSlot
	srv.mu.Unlock()
	if _, tunnel, _, _ := nodeState(srv, "n1"); next2 != next || tunnel {
		t.Fatalf("superviseOnce touched a parked node: NextSlot %d then %d, tunnel=%v", next, next2, tunnel)
	}
	connectOnce(t, net.JoinHostPort(srv.opt.BindHost, itoa(public)))
	parked, tunnel, target, pslot = nodeState(srv, "n1")
	srv.mu.Lock()
	public2 := srv.st.Nodes["n1"].PublicPort
	srv.mu.Unlock()
	if parked || !tunnel || pslot != slot || public2 != public || target == 0 {
		t.Fatalf("after a connection: parked=%v tunnel=%v slot=%d public=%d target=%d", parked, tunnel, pslot, public2, target)
	}
}

// A tunnel that will not come back is not parked any more: the supervisor's
// reprovision path owns it from here.
func TestFailedWakeHandsNodeToSupervisor(t *testing.T) {
	srv, _ := testServer(t)
	var failing atomic.Bool
	srv.opt.StartTunnel = func(tun *Tunnel) bool {
		if failing.Load() {
			return false
		}
		tun.up.Store(true)
		return true
	}
	_, public := registerNode(t, srv, "n1")
	srv.opt.IdleTTL = 10 * time.Millisecond
	time.Sleep(30 * time.Millisecond)
	srv.parkIdle()
	if parked, _, _, _ := nodeState(srv, "n1"); !parked {
		t.Fatal("node was not parked")
	}
	failing.Store(true)
	connectOnce(t, net.JoinHostPort(srv.opt.BindHost, itoa(public)))
	if parked, tunnel, _, _ := nodeState(srv, "n1"); parked || tunnel {
		t.Fatalf("failed wake: parked=%v tunnel=%v", parked, tunnel)
	}
}
