package vghub

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func randRead(b []byte) (int, error) { return rand.Read(b) }

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPythonSchemaFixtureRead(t *testing.T) {
	src := filepath.Join("testdata", "hub-python.sqlite")
	dst := filepath.Join(t.TempDir(), "hub.sqlite")
	copyFile(t, src, dst)
	db, err := OpenDB(dst, "DELETE")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	nodes, err := db.LoadNodes()
	if err != nil {
		t.Fatal(err)
	}
	n, ok := nodes.Get("fixture.example")
	if !ok {
		t.Fatal("fixture node missing")
	}
	if strOf(n["ip"]) != "1.2.3.4" || strOf(n["country"]) != "JP" ||
		toInt(n["tcp_port"], 0) != 443 || toInt(n["sessions"], 0) != 12 {
		t.Fatalf("node fields: %+v", n)
	}
	if toInt(n["score_own"], 0) != 777 || toFloat(n["score"], 0) != 42 {
		t.Fatalf("score split: own=%v src=%v", n["score_own"], n["score"])
	}
	if toFloat(n["alive_ewma"], 0) != 0.75 || toInt(n["streak"], 0) != 3 ||
		toInt(n["fail_run"], 0) != 0 {
		t.Fatalf("probe state: %+v", n)
	}
	if ips := toStrings(n["ips"]); len(ips) != 2 || ips[0] != "1.2.3.4" {
		t.Fatalf("ips: %v", ips)
	}
	if got := toStrings(n["sources"]); !reflect.DeepEqual(got, []string{"vpngate_official", "giamping_gp"}) {
		t.Fatalf("sources: %v", got)
	}
	if toInt(n["gp"], 0) != 1 || toInt(n["alive"], 0) != 1 {
		t.Fatalf("flags: %+v", n)
	}
	quality, err := db.LoadQuality()
	if err != nil || len(quality) != 1 {
		t.Fatalf("quality: %v %v", quality, err)
	}
	if quality["1.2.3.4"].TS != 1764547200 || quality["1.2.3.4"].STS != 3 {
		t.Fatalf("quality row: %+v", quality["1.2.3.4"])
	}
	if q, ok := quality["1.2.3.4"].Q.(map[string]any); !ok || toInt(q["risk"], 0) != 12 {
		t.Fatalf("quality q: %+v", quality["1.2.3.4"].Q)
	}
	runs, err := db.LoadRuns(10)
	if err != nil || len(runs) != 1 || runs[0].Total != 1001 || runs[0].Alive != 500 {
		t.Fatalf("runs: %+v %v", runs, err)
	}
	if len(runs[0].Errors) != 1 || runs[0].Errors[0] != "vpngate_csv: boom" {
		t.Fatalf("run errors: %+v", runs[0].Errors)
	}
	if v, ok, err := db.KVGet("hub:gpcfg"); err != nil || !ok || !strings.Contains(v, "udp") {
		t.Fatalf("kv: %q %v %v", v, ok, err)
	}
	if v, _ := db.CounterMeta("pc_calls", cNowFixture()); v != 7 {
		t.Fatalf("counter: %d", v)
	}
}

func TestSchemaColumnParity(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "x.sqlite"), "DELETE")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.SQL().Query("PRAGMA table_info(nodes)")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt any
		rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk)
		cols = append(cols, name)
	}
	// The first 32 columns must be exactly the Python NODE_COLUMN_ORDER.
	if len(cols) < len(NodeColumnOrder) {
		t.Fatalf("only %d columns", len(cols))
	}
	if !reflect.DeepEqual(cols[:len(NodeColumnOrder)], NodeColumnOrder) {
		t.Fatalf("prefix mismatch:\n got %v\nwant %v", cols[:len(NodeColumnOrder)], NodeColumnOrder)
	}
	for _, want := range []string{"sp_ewma", "sp_n", "sp_last", "sp_ts", "sp_fail", "q", "q_ip",
		"q_ts", "veto", "pc_ts", "pc_type", "pc_risk", "sa_score", "sa_resproxy", "sa_vpn",
		"sa_dc", "sa_ts", "x4_vpn", "x4_dc", "surv_ewma", "alive_long", "surv_ts", "u_ok",
		"u_ewma", "u_streak", "u_flap"} {
		found := false
		for _, c := range cols {
			if c == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing daemon column %s", want)
		}
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "h.sqlite")
	db, err := OpenDB(path, "WAL")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	nodes := NewNodes()
	node := BuildNode("host.example", map[string]any{
		"ip": "1.2.3.4", "tcp_port": int64(443), "country": "JP",
		"sessions": int64(9), "speed_mbps": 2.5, "score": 4.5,
	}, map[string]bool{"1.2.3.4": true}, map[string]bool{"vpngate_official": true},
		map[string]string{"vpngate_official": "2026-12-02T00:00:00Z"},
		"2026-12-02T00:00:00Z", "2026-12-02T00:00:00Z", "2026-12-02T00:00:00Z")
	node["score_own"] = int64(321)
	node["alive"] = int64(1)
	node["last_ok"] = "2026-12-02T00:00:00Z"
	nodes.Set("host.example", node)
	if err := db.SaveNodes(nodes, 1); err != nil {
		t.Fatal(err)
	}
	// The speed daemon owns these columns; seed them directly, then a second
	// hub save must not clobber them.
	if _, err := db.SQL().Exec("UPDATE nodes SET sp_ewma=3.5, sp_n=2 WHERE host=?", "host.example"); err != nil {
		t.Fatal(err)
	}
	node["sessions"] = int64(10)
	if err := db.SaveNodes(nodes, 1); err != nil {
		t.Fatal(err)
	}
	loaded, err := db.LoadNodes()
	if err != nil || loaded.Len() != 1 {
		t.Fatalf("load: %v %d", err, loaded.Len())
	}
	got, _ := loaded.Get("host.example")
	if toInt(got["score_own"], 0) != 321 || toFloat(got["speed_mbps"], 0) != 2.5 ||
		toFloat(got["sp_ewma"], 0) != 3.5 || toInt(got["sp_n"], 0) != 2 ||
		toInt(got["sessions"], 0) != 10 {
		t.Fatalf("roundtrip: %+v", got)
	}
	// Daemon columns must survive a hub save.
	if err := db.SQL().QueryRow("SELECT sp_ewma FROM nodes WHERE host=?", "host.example").Scan(new(float64)); err != nil {
		t.Fatalf("sp_ewma clobbered: %v", err)
	}
	for i := range 205 {
		if err := db.InsertRun(RunEntry{At: "2026-12-02T00:00:00Z", Total: int64(i)}); err != nil {
			t.Fatal(err)
		}
	}
	runs, err := db.LoadRuns(1000)
	if err != nil || len(runs) != RunsInDB {
		t.Fatalf("trim: %d %v", len(runs), err)
	}
	if runs[len(runs)-1].Total != 204 {
		t.Fatalf("runs not chronological: %+v", runs[len(runs)-1])
	}
}

func TestImportNodesJSON(t *testing.T) {
	c := testConfig(t)
	nodes := map[string]any{
		"schema": 1,
		"nodes": map[string]any{
			"legacy.example": map[string]any{
				"ip": "9.9.9.9", "tcp_port": 443, "country": "JP", "sources": []any{"vpngate_csv"},
				"ips": []any{"9.9.9.9"}, "first_seen": "2026-12-01T00:00:00Z",
			},
		},
	}
	data, _ := json.Marshal(nodes)
	os.WriteFile(c.NodesPath, data, 0o644)
	history := map[string]any{"runs": []any{map[string]any{"at": "2026-12-01T00:00:00Z",
		"duration_s": 1.5, "added": 2, "updated": 3, "unchanged": 4, "missing": 5, "total": 9}}}
	hdata, _ := json.Marshal(history)
	os.WriteFile(c.HistoryPath, hdata, 0o644)
	db, err := OpenDB(c.DBPath, "DELETE")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	count, err := db.ImportNodesJSON(c.NodesPath, c.HistoryPath, false)
	if err != nil || count != 1 {
		t.Fatalf("import: count=%d err=%v", count, err)
	}
	loaded, _ := db.LoadNodes()
	if n, ok := loaded.Get("legacy.example"); !ok || strOf(n["ip"]) != "9.9.9.9" {
		t.Fatalf("imported node: %+v", n)
	}
	runs, _ := db.LoadRuns(10)
	if len(runs) != 1 || runs[0].Added != 2 || runs[0].Missing != 5 {
		t.Fatalf("history import: %+v", runs)
	}
	// Second call is a no-op thanks to the meta marker.
	if count, err := db.ImportNodesJSON(c.NodesPath, c.HistoryPath, false); err != nil || count != 0 {
		t.Fatalf("second import: %d %v", count, err)
	}
}

func cNowFixture() time.Time { return time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC) }

var _ = sql.ErrNoRows
var _ = io.Discard

// TestGoDBReadableByPython proves the rollback path: a Go-written store must be
// readable by the Python baseline's sqlite code. Skipped when python3 is absent.
func TestGoDBReadableByPython(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	path := filepath.Join(t.TempDir(), "h.sqlite")
	db, err := OpenDB(path, "WAL")
	if err != nil {
		t.Fatal(err)
	}
	nodes := NewNodes()
	n := BuildNode("py.example", map[string]any{"ip": "1.2.3.4", "tcp_port": int64(443),
		"country": "JP", "sessions": int64(7), "speed_mbps": 1.5, "score": 4.5},
		map[string]bool{"1.2.3.4": true}, map[string]bool{"vpngate_official": true},
		map[string]string{"vpngate_official": "2026-12-02T00:00:00Z"},
		"2026-12-02T00:00:00Z", "2026-12-02T00:00:00Z", "2026-12-02T00:00:00Z")
	n["score_own"] = int64(321)
	n["alive"] = int64(1)
	nodes.Set("py.example", n)
	if err := db.SaveNodes(nodes, 100); err != nil {
		t.Fatal(err)
	}
	db.Close()
	script := `
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.row_factory = sqlite3.Row
r = c.execute("SELECT * FROM nodes WHERE host='py.example'").fetchone()
assert r["ip"] == "1.2.3.4", r["ip"]
assert r["cc"] == "JP", r["cc"]
assert r["score"] == 321, r["score"]
assert abs(r["src_score"] - 4.5) < 1e-9, r["src_score"]
assert r["alive"] == 1
caps = {row[1] for row in c.execute("PRAGMA table_info(nodes)")}
for col in ("sp_ewma","q_ip","u_ewma","fail_run","prev_alive"):
    assert col in caps, col
c.execute("UPDATE nodes SET sp_ewma=2.5 WHERE host='py.example'")
c.commit()
print("OK")
`
	out, err := exec.Command(python, "-c", script, path).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "OK") {
		t.Fatalf("python read/write failed: %v: %s", err, out)
	}
}
