package vghub

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProbeTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	ok, rtt := probeTCP(context.Background(), "127.0.0.1", port, 1.0)
	if !ok || rtt < 0 {
		t.Fatalf("listener probe: ok=%v rtt=%d", ok, rtt)
	}
	ok, _ = probeTCP(context.Background(), "127.0.0.1", closedPort(t), 0.5)
	if ok {
		t.Fatal("closed port must fail")
	}
}

func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func TestProbeUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 64)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(buf[:n], addr)
		}
	}()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	ok, _ := probeUDP(context.Background(), "127.0.0.1", port, 1.0)
	if !ok {
		t.Fatal("udp echo probe failed")
	}
}

func TestProbeTargetsTiers(t *testing.T) {
	c := testConfig(t)
	nodes := NewNodes()
	alive := BuildNode("alive.example", map[string]any{"ip": "1.1.1.1", "tcp_port": int64(443), "last_ok": "2026-12-01T23:00:00Z"},
		nil, nil, nil, "s", "s", "s")
	alive["alive"] = int64(1)
	nodes.Set("alive.example", alive)
	never := BuildNode("never.example", map[string]any{"ip": "2.2.2.2", "udp_port": int64(1194)},
		nil, nil, nil, "s", "s", "s")
	nodes.Set("never.example", never)
	stale := BuildNode("stale.example", map[string]any{"ip": "3.3.3.3", "tcp_port": int64(443)},
		nil, nil, nil, "s", "s", "s")
	stale["last_probe_ts"] = "2026-11-01T00:00:00Z"
	stale["last_ok"] = "2026-11-01T00:00:00Z"
	stale["fail_run"] = int64(7)
	nodes.Set("stale.example", stale)
	gp := BuildNode("gp.example", map[string]any{"ip": "4.4.4.4"},
		nil, nil, nil, "s", "s", "s")
	gp["gp"] = int64(1)
	nodes.Set("gp.example", gp)
	noPort := BuildNode("noport.example", map[string]any{"ip": "5.5.5.5"},
		nil, nil, nil, "s", "s", "s")
	nodes.Set("noport.example", noPort)

	tier1, tier2, tail := c.ProbeTargets(nodes, 9443, 0, 5.0)
	if tail != c.ProbeTailDefault {
		t.Fatalf("tail=%d", tail)
	}
	names := map[string]bool{}
	for _, tg := range tier1 {
		names[tg.host] = true
	}
	for _, h := range []string{"alive.example", "never.example", "gp.example", "noport.example"} {
		if !names[h] {
			t.Fatalf("tier1 missing %s: %+v", h, tier1)
		}
	}
	if len(tier2) != 1 || tier2[0].host != "stale.example" {
		t.Fatalf("tier2: %+v", tier2)
	}
	if tier2[0].timeout != c.ProbeTimeoutCheap {
		t.Fatalf("observation timeout: %v", tier2[0].timeout)
	}
	for _, tg := range tier1 {
		if tg.host == "gp.example" && (tg.kind != "udp" || tg.port != 9443) {
			t.Fatalf("gp target: %+v", tg)
		}
		if tg.host == "noport.example" && (tg.kind != "tcp" || tg.port != c.ProbeFallbackPort) {
			t.Fatalf("fallback target: %+v", tg)
		}
	}
}

func TestScaleGuard(t *testing.T) {
	c := testConfig(t)
	tier1 := []probeTarget{{host: "a", timeout: 5}}
	tier2 := make([]probeTarget, 1000)
	for i := range tier2 {
		tier2[i] = probeTarget{host: "t", timeout: 5}
	}
	targets, conc, maxT, guard, sliceN := ScaleGuard(c, tier1, tier2, 5, 1000)
	if guard == "none" {
		t.Fatalf("expected guard action, got none (slice=%d conc=%d maxT=%v)", sliceN, conc, maxT)
	}
	if len(targets) != len(tier1)+sliceN || sliceN >= 1000 {
		t.Fatalf("targets=%d slice=%d", len(targets), sliceN)
	}
	if maxT < c.ProbeTimeoutMin {
		t.Fatalf("timeout below floor: %v", maxT)
	}
}

func TestComputeOwnScore(t *testing.T) {
	node := Node{"u_ewma": nil, "u_streak": int64(0), "rtt_ms": int64(0),
		"uptime_days": int64(0), "tcp_port": int64(443), "prev_alive": int64(-1),
		"flap": int64(0), "streak": int64(0), "probe_n": int64(0), "probe_ok": int64(0)}
	score := ComputeOwnScore(node, 1)
	if score != 455 {
		t.Fatalf("score=%d want 455", score)
	}
	if toFloat(node["alive_ewma"], 0) != 1.0 {
		t.Fatalf("ewma seed: %v", node["alive_ewma"])
	}
	// Second observation with a full u_ewma and 500ms rtt: rtt contributes 0.
	node2 := Node{"alive_ewma": 1.0, "u_ewma": 1.0, "u_streak": int64(48),
		"rtt_ms": int64(500), "uptime_days": int64(90), "tcp_port": int64(443),
		"prev_alive": int64(1), "flap": int64(0), "streak": int64(47),
		"probe_n": int64(1), "probe_ok": int64(1)}
	score2 := ComputeOwnScore(node2, 1)
	// 0.35 + 0.22 + 0.15*0 + 0.13 + 0.05 + 0.05 = 0.80
	if score2 != 800 {
		t.Fatalf("score2=%d want 800", score2)
	}
}

func TestApplyProbeResults(t *testing.T) {
	nodes := NewNodes()
	n := BuildNode("a", map[string]any{"ip": "1.1.1.1"}, nil, nil, nil, "s", "s", "s")
	nodes.Set("a", n)
	alive := ApplyProbeResults(nodes, map[string]probeResult{"a": {ok: true, rtt: 42}}, "2026-12-02T00:00:00Z")
	if alive != 1 || toInt(n["alive"], 0) != 1 || toInt(n["rtt_ms"], 0) != 42 ||
		strOf(n["last_ok"]) != "2026-12-02T00:00:00Z" {
		t.Fatalf("alive apply: %+v", n)
	}
	ApplyProbeResults(nodes, map[string]probeResult{"a": {ok: false}}, "2026-12-02T00:30:00Z")
	if toInt(n["alive"], 0) != 0 || toInt(n["fail_run"], 0) != 1 {
		t.Fatalf("dead apply: %+v", n)
	}
}

func TestSourceServerRoundTrip(t *testing.T) {
	srv := newSourceServer(t)
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func newSourceServer(t *testing.T) *httptest.Server {
	t.Helper()
	blob := buildOfficialFile(t, true)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("message") != "" {
			http.Error(w, "no giamping", http.StatusBadGateway)
			return
		}
		w.Write(blob)
	}))
}

var _ = time.Now
