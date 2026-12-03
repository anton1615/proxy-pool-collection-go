package vghub

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func aliveNode(host, ip string, score int64) Node {
	n := BuildNode(host, map[string]any{
		"ip": ip, "tcp_port": int64(443), "country": "JP", "sessions": int64(3),
		"speed_mbps": 1.5, "score": 2.5,
	}, map[string]bool{ip: true}, map[string]bool{"vpngate_official": true},
		map[string]string{"vpngate_official": "2026-12-02T00:00:00Z"},
		"2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z", "2026-12-02T00:00:00Z")
	n["alive"] = int64(1)
	n["last_ok"] = "2026-12-02T00:00:00Z"
	n["score_own"] = score
	n["rtt_ms"] = int64(42)
	return n
}

func TestBuildNodesDoc(t *testing.T) {
	c := testConfig(t)
	nodes := NewNodes()
	a := aliveNode("a.example", "1.2.3.4", 500)
	a["sp_ewma"] = 2.0
	a["sp_n"] = int64(1)
	nodes.Set("a.example", a)
	gp := aliveNode("gp.example", "5.6.7.8", 700)
	gp["gp"] = int64(1)
	gp["sources"] = []string{"giamping_gp"}
	gp["sp_ewma"] = 3.0
	gp["sp_n"] = int64(1)
	nodes.Set("gp.example", gp)
	noPort := aliveNode("noport.example", "9.9.9.9", 100)
	noPort["tcp_port"] = int64(0)
	nodes.Set("noport.example", noPort)
	stale := aliveNode("stale.example", "8.8.8.8", 900)
	stale["last_ok"] = "2026-12-01T00:00:00Z" // > 3*30min before now
	nodes.Set("stale.example", stale)
	vetoed := aliveNode("veto.example", "7.7.7.7", 1000)
	vetoed["veto"] = int64(1)
	vetoed["sp_ewma"] = 4.0
	vetoed["sp_n"] = int64(1)
	nodes.Set("veto.example", vetoed)
	unverified := aliveNode("u.example", "6.6.6.6", 1100)
	nodes.Set("u.example", unverified)

	qmap := map[string]map[string]any{
		"1.2.3.4": {"r": 12, "f": "010"},
	}
	now := c.Now()
	docs, counts := c.BuildNodesDoc(nodes, qmap, c.nowISO(), now.UnixMilli(), 100, 443, true)
	if counts.Stale != 1 || counts.Vetoed != 1 || counts.Unverified != 2 {
		t.Fatalf("counts: %+v", counts)
	}
	// a (tcp), gp (g), veto (tcp) are publishable; noport is dropped by contract.
	if len(docs) != 3 {
		t.Fatalf("published %d: %+v", len(docs), docs)
	}
	byIP := map[string]map[string]any{}
	for _, d := range docs {
		byIP[strOf(d["ip"])] = d
	}
	if d := byIP["1.2.3.4"]; d["k"] != "t" || toInt(d["p"], 0) != 443 ||
		toInt(d["sc"], 0) != 500 || toInt(d["pi"], 0) != 42 || d["cc"] != "JP" ||
		toInt(d["r"], 0) != 12 || d["f"] != "010" {
		t.Fatalf("tcp doc: %+v", d)
	}
	if d := byIP["5.6.7.8"]; d["k"] != "g" || toInt(d["p"], 0) != 443 {
		t.Fatalf("gp doc: %+v", d)
	}
	if d := byIP["7.7.7.7"]; d["k"] != "t" {
		t.Fatalf("veto doc should publish without risk: %+v", d)
	}
	if _, ok := byIP["6.6.6.6"]; ok {
		t.Fatal("unverified node must not publish with require_sp")
	}
}

func TestBuildNodesDocRequireSPOff(t *testing.T) {
	c := testConfig(t)
	nodes := NewNodes()
	n := aliveNode("u.example", "6.6.6.6", 1)
	nodes.Set("u.example", n)
	now := c.Now()
	docs, _ := c.BuildNodesDoc(nodes, nil, c.nowISO(), now.UnixMilli(), 10, 443, false)
	if len(docs) != 1 {
		t.Fatalf("alive hand-off must include unverified nodes: %+v", docs)
	}
}

func TestShrinkGuard(t *testing.T) {
	c := testConfig(t)
	if !c.ShrinkGuard(100, 10) {
		t.Fatal("10 of 100 must trip the guard")
	}
	if c.ShrinkGuard(40, 10) {
		t.Fatal("base below SHRINK_MIN_BASE must not trip")
	}
	if c.ShrinkGuard(100, 60) {
		t.Fatal("60 of 100 must not trip")
	}
}

func TestRoundPublishesFourFilesAndShrink(t *testing.T) {
	c := testConfig(t)
	// Serve one official host so the round has a node.
	srv := newSourceServer(t)
	defer srv.Close()
	c.OfficialURL, c.CSVURL, c.GiampingURL = srv.URL, srv.URL, srv.URL
	if rc := c.RunRound(RoundOptions{NoProbe: true, NoPublish: true}); rc != 0 {
		t.Fatalf("round rc=%d", rc)
	}
	for _, path := range []string{
		c.NodesPath,
		filepath.Join(c.PublishDir, "hub-nodes.json"),
		filepath.Join(c.PublishDir, "alive-nodes.json"),
		filepath.Join(c.PublishDir, "hub-stats.json"),
		filepath.Join(c.PublishDir, "hub-quality.json"),
		c.StatsPath, c.HistoryPath,
	} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("missing %s: %v", path, err)
		}
	}
	var nodesDoc map[string]any
	data, _ := os.ReadFile(filepath.Join(c.PublishDir, "hub-nodes.json"))
	if err := json.Unmarshal(data, &nodesDoc); err != nil {
		t.Fatal(err)
	}
	if toInt(nodesDoc["stored"], 0) < 1 {
		t.Fatalf("stored: %+v", nodesDoc)
	}
	var stats map[string]any
	data, _ = os.ReadFile(filepath.Join(c.PublishDir, "hub-stats.json"))
	if err := json.Unmarshal(data, &stats); err != nil {
		t.Fatal(err)
	}
	if _, ok := stats["by_source"]; !ok {
		t.Fatalf("stats shape: %+v", stats)
	}
	if toInt(stats["publish_skipped_shrink"], -1) != 0 {
		t.Fatalf("shrink flag: %+v", stats["publish_skipped_shrink"])
	}

	// Now fake a large previous publish and re-run: hub-nodes.json must stay.
	prev := []byte(`{"total": 1000}`)
	path := filepath.Join(c.PublishDir, "hub-nodes.json")
	if err := os.WriteFile(path, prev, 0o644); err != nil {
		t.Fatal(err)
	}
	if rc := c.RunRound(RoundOptions{NoProbe: true, NoPublish: true}); rc != 0 {
		t.Fatalf("round2 rc=%d", rc)
	}
	got, _ := os.ReadFile(path)
	if string(got) != string(prev) {
		t.Fatalf("shrink guard overwrote hub-nodes.json: %s", got)
	}
	data, _ = os.ReadFile(filepath.Join(c.PublishDir, "hub-stats.json"))
	if err := json.Unmarshal(data, &stats); err != nil {
		t.Fatal(err)
	}
	if stats["publish_skipped_shrink"] != true || toInt(stats["prev_published"], 0) != 1000 {
		t.Fatalf("shrink stats: %+v", stats)
	}
	// alive-nodes.json keeps the every-alive hand-off shape.
	data, _ = os.ReadFile(filepath.Join(c.PublishDir, "alive-nodes.json"))
	var aliveDoc map[string]any
	if err := json.Unmarshal(data, &aliveDoc); err != nil {
		t.Fatal(err)
	}
	if aliveDoc["schema"] != float64(1) || aliveDoc["total"] == nil {
		t.Fatalf("alive doc: %+v", aliveDoc)
	}
}

func TestAtomicWriteJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.json")
	if err := AtomicWriteJSON(path, map[string]any{"a": 1}, -1, -1); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("mode: %v %v", st.Mode(), err)
	}
	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".tmp-*"))
	if len(matches) != 0 {
		t.Fatalf("temp files left: %v", matches)
	}
}

func TestBuildStats(t *testing.T) {
	c := testConfig(t)
	nodes := NewNodes()
	nodes.Set("a", aliveNode("a", "1.1.1.1", 1))
	nodes.Set("b", aliveNode("b", "2.2.2.2", 2))
	stats := BuildStatsForTest(c, nodes, []RunEntry{{Added: 2, Updated: 3, Missing: 4}})
	if toInt(stats["total"], 0) != 2 || toInt(stats["live"], -1) != 2 {
		t.Fatalf("stats: %+v", stats)
	}
	trend := stats["trend"].(map[string]any)
	if toInt(trend["added"], 0) != 2 || toInt(trend["runs"], 0) != 1 {
		t.Fatalf("trend: %+v", trend)
	}
	if stats["store_path"] != c.DBPath {
		t.Fatalf("store_path: %v", stats["store_path"])
	}
}

func BuildStatsForTest(c Config, nodes *Nodes, runs []RunEntry) map[string]any {
	return c.BuildStats(nodes, blankSourceStats(), runs, 1.5, CountLive(nodes), CountWithPort(nodes), nil)
}

var _ = time.Now

func TestRoundProbesLocalNode(t *testing.T) {
	c := testConfig(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer srv.Close()
	c.OfficialURL, c.CSVURL, c.GiampingURL = srv.URL, srv.URL, srv.URL

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	seed := map[string]any{
		"schema": 1,
		"nodes": map[string]any{
			"local.example": map[string]any{
				"ip": "127.0.0.1", "tcp_port": port, "country": "JP",
				"ips": []any{"127.0.0.1"}, "sources": []any{"vpngate_csv"},
				"source_seen": map[string]any{"vpngate_csv": "2026-12-01T00:00:00Z"},
				"first_seen":  "2026-12-01T00:00:00Z", "last_seen": "2026-12-01T00:00:00Z",
				"last_changed": "2026-12-01T00:00:00Z", "alive": 0, "prev_alive": -1,
			},
		},
	}
	data, _ := json.Marshal(seed)
	if err := os.WriteFile(c.NodesPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if rc := c.RunRound(RoundOptions{NoPublish: true}); rc != 0 {
		t.Fatalf("round rc=%d", rc)
	}
	var aliveDoc map[string]any
	data, _ = os.ReadFile(filepath.Join(c.PublishDir, "alive-nodes.json"))
	if err := json.Unmarshal(data, &aliveDoc); err != nil {
		t.Fatal(err)
	}
	if toInt(aliveDoc["total"], -1) != 1 {
		t.Fatalf("probe did not mark the local node alive: %+v", aliveDoc)
	}
	nodesList, _ := aliveDoc["nodes"].([]any)
	if len(nodesList) != 1 {
		t.Fatalf("alive nodes: %+v", aliveDoc["nodes"])
	}
	n0, _ := nodesList[0].(map[string]any)
	if toInt(n0["p"], 0) != int64(port) || n0["k"] != "t" {
		t.Fatalf("probe-published node: %+v", n0)
	}
	// require_sp keeps it out of the KV payload until the speed daemon verifies it.
	var nodesDoc map[string]any
	data, _ = os.ReadFile(filepath.Join(c.PublishDir, "hub-nodes.json"))
	json.Unmarshal(data, &nodesDoc)
	if toInt(nodesDoc["total"], -1) != 0 {
		t.Fatalf("hub:nodes must be verified-only: %+v", nodesDoc)
	}
}
