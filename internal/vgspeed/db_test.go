package vgspeed

import (
	"testing"
	"time"
)

var fixedNow = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

func TestSchemaCompatibleWithPythonColumns(t *testing.T) {
	db := newTestDB(t)
	have, err := db.columns()
	if err != nil {
		t.Fatal(err)
	}
	for _, col := range SpeedColumns {
		if !have[col[0]] {
			t.Errorf("fixture schema missing %s", col[0])
		}
	}
	for _, name := range []string{"host", "ip", "alive", "score", "sessions"} {
		if !have[name] {
			t.Errorf("hub column %s missing", name)
		}
	}
	added, err := db.EnsureColumns()
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 0 {
		t.Fatalf("full schema should add nothing, added %v", added)
	}
}

func TestEnsureColumnsAddsMissing(t *testing.T) {
	path := t.TempDir() + "/old.sqlite"
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mustExec(t, db, "CREATE TABLE nodes(host TEXT PRIMARY KEY, ip TEXT, alive INTEGER DEFAULT 0)")
	added, err := db.EnsureColumns()
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != len(SpeedColumns) {
		t.Fatalf("added %d columns, want %d", len(added), len(SpeedColumns))
	}
}

func TestWriteSpeedSuccessBuildsEWMA(t *testing.T) {
	db := newTestDB(t)
	insertNode(t, db, "h1", "1.1.1.1", 1, nil)
	m1 := 10.0
	if err := db.WriteSpeed("h1", Result{OK: true, Median: &m1, Samples: []float64{10}}, fixedNow); err != nil {
		t.Fatal(err)
	}
	var ewma, n, fail, ok int
	var last float64
	var uEWMA float64
	if err := db.db.QueryRow("SELECT sp_ewma, sp_n, sp_last, sp_fail, u_ok, u_ewma FROM nodes WHERE host='h1'").
		Scan(&ewma, &n, &last, &fail, &ok, &uEWMA); err != nil {
		t.Fatal(err)
	}
	if ewma != 10 || n != 1 || last != 10 || fail != 0 || ok != 1 || uEWMA != 1 {
		t.Fatalf("first write ewma=%v n=%d last=%v fail=%d ok=%d u=%v", ewma, n, last, fail, ok, uEWMA)
	}
	m2 := 20.0
	if err := db.WriteSpeed("h1", Result{OK: true, Median: &m2}, fixedNow.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var ewma2 float64
	var n2 int
	_ = db.db.QueryRow("SELECT sp_ewma, sp_n FROM nodes WHERE host='h1'").Scan(&ewma2, &n2)
	// 0.3*20 + 0.7*10 = 13
	if ewma2 != 13 || n2 != 2 {
		t.Fatalf("second write ewma=%v n=%d, want 13/2", ewma2, n2)
	}
}

func TestWriteSpeedFailureUsesSentinelAndTracksFlap(t *testing.T) {
	db := newTestDB(t)
	insertNode(t, db, "h1", "1.1.1.1", 1, map[string]any{
		"sp_ewma": 10.0, "sp_n": 3, "u_ok": 1, "u_ewma": 0.9, "u_streak": 4, "u_flap": 0,
	})
	if err := db.WriteSpeed("h1", Result{OK: false, Retries: 3}, fixedNow); err != nil {
		t.Fatal(err)
	}
	var ewma, fail, uOK, streak, flap int
	var uEWMA float64
	if err := db.db.QueryRow("SELECT sp_ewma, sp_fail, u_ok, u_ewma, u_streak, u_flap FROM nodes WHERE host='h1'").
		Scan(&ewma, &fail, &uOK, &uEWMA, &streak, &flap); err != nil {
		t.Fatal(err)
	}
	if ewma != -1 || fail != 1 || uOK != 0 || streak != 0 || flap != 1 {
		t.Fatalf("failure row: ewma=%d fail=%d u_ok=%d streak=%d flap=%d", ewma, fail, uOK, streak, flap)
	}
	// 0.3*0 + 0.7*0.9 = 0.63
	if uEWMA != 0.63 {
		t.Fatalf("u_ewma=%v want 0.63", uEWMA)
	}
}

func TestWriteSpeedMissingRowIsNoop(t *testing.T) {
	db := newTestDB(t)
	m := 1.0
	if err := db.WriteSpeed("absent", Result{OK: true, Median: &m}, fixedNow); err != nil {
		t.Fatalf("unexpected: %v", err)
	}
}

func TestResetSpeedStateAndSemantics(t *testing.T) {
	db := newTestDB(t)
	insertNode(t, db, "measured", "1.1.1.1", 1, map[string]any{"sp_ewma": 9.0, "sp_n": 2, "u_ewma": 0.8})
	insertNode(t, db, "blank", "2.2.2.2", 1, nil)
	nodes, verified, err := db.ResetSpeedState(fixedNow, nil)
	if err != nil {
		t.Fatal(err)
	}
	if nodes != 2 || verified != 1 {
		t.Fatalf("reset counted nodes=%d verified=%d", nodes, verified)
	}
	var n int
	_ = db.db.QueryRow("SELECT COUNT(*) FROM nodes WHERE sp_ewma IS NOT NULL OR sp_n<>0").Scan(&n)
	if n != 0 {
		t.Fatalf("%d nodes still carry speed state", n)
	}
	var u float64
	_ = db.db.QueryRow("SELECT u_ewma FROM nodes WHERE host='measured'").Scan(&u)
	if u != 0.8 {
		t.Fatalf("u_ewma cleared to %v; must be kept", u)
	}
	got, err := db.Semantics()
	if err != nil || got != SpeedSemantics {
		t.Fatalf("semantics=%q err=%v", got, err)
	}
}

func TestScrubScamAndCounters(t *testing.T) {
	db := newTestDB(t)
	mustExec(t, db, "INSERT INTO quality(ip,q,ts,scam,sts) VALUES('1.1.1.1','{}',1,80,1)")
	n, err := db.ScrubScam()
	if err != nil || n != 1 {
		t.Fatalf("scrub n=%d err=%v", n, err)
	}
	var scam any
	_ = db.db.QueryRow("SELECT scam FROM quality WHERE ip='1.1.1.1'").Scan(&scam)
	if scam != nil {
		t.Fatalf("scam=%v, want NULL", scam)
	}
	key := DayKey("pc_calls", fixedNow)
	if db.CounterGet(key) != 0 {
		t.Fatal("counter should start at 0")
	}
	_ = db.CounterAdd(key, 1)
	_ = db.CounterAdd(key, 2)
	if got := db.CounterGet(key); got != 3 {
		t.Fatalf("counter=%d want 3", got)
	}
}

func TestPickTargetsOrderingAndCooldowns(t *testing.T) {
	db := newTestDB(t)
	insertNode(t, db, "never", "1.0.0.1", 1, nil)
	insertNode(t, db, "old", "1.0.0.2", 1, map[string]any{"sp_ts": "2026-11-01T00:00:00Z", "sp_ewma": 5.0})
	insertNode(t, db, "dead-recent", "1.0.0.3", 1, map[string]any{"sp_ts": "2026-12-02T11:00:00Z", "sp_ewma": -1.0})
	insertNode(t, db, "offline", "1.0.0.4", 0, nil)
	insertNode(t, db, "fail-recent", "1.0.0.5", 1, map[string]any{
		"sp_ts": "2026-12-02T11:30:00Z", "sp_ewma": 2.0, "sp_fail": 5,
	})
	insertNode(t, db, "dead-expired", "1.0.0.6", 1, map[string]any{
		"sp_ts": "2026-11-02T00:00:00Z", "sp_ewma": -1.0, "sp_fail": 9,
	})
	insertNode(t, db, "fresh", "1.0.0.7", 1, map[string]any{"sp_ts": "2026-12-02T11:45:00Z", "sp_ewma": 8.0})

	got, err := db.PickTargetsCooldown(10, 5, 86400, 7200, nil, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"never", "old", "dead-expired", "fresh"}
	if len(got) != len(want) {
		t.Fatalf("targets=%d want %d: %+v", len(got), len(want), hosts(got))
	}
	for i, h := range want {
		if got[i].Host != h {
			t.Fatalf("target[%d]=%s want %s (order %v)", i, got[i].Host, h, hosts(got))
		}
	}

	only, err := db.PickTargetsCooldown(10, 5, 86400, 7200, []string{"fresh", "dead-expired"}, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(only) != 2 || only[0].Host != "dead-expired" || only[1].Host != "fresh" {
		t.Fatalf("only hosts: %v", hosts(only))
	}
}

func hosts(ts []Target) []string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.Host
	}
	return out
}

func TestDue(t *testing.T) {
	db := newTestDB(t)
	due, err := db.Due(3600, fixedNow)
	if err != nil || !due {
		t.Fatalf("empty db due=%v err=%v", due, err)
	}
	insertNode(t, db, "h", "1.1.1.1", 1, map[string]any{"sp_ts": "2026-12-02T11:45:00Z"})
	due, _ = db.Due(3600, fixedNow)
	if due {
		t.Fatal("30 min old measurement must not be due")
	}
	insertNode(t, db, "n", "1.1.1.2", 1, nil)
	due, _ = db.Due(3600, fixedNow)
	if !due {
		t.Fatal("a never-measured alive node must make the batch due")
	}
}

func TestPickQualityBackfill(t *testing.T) {
	db := newTestDB(t)
	insertNode(t, db, "null-low", "1.0.0.1", 1, map[string]any{"sessions": 1})
	insertNode(t, db, "null-high", "1.0.0.2", 1, map[string]any{"sessions": 9})
	insertNode(t, db, "fresh", "1.0.0.3", 1, map[string]any{
		"sessions": 20, "q": `{"proxy": false}`, "q_ip": "1.0.0.3", "q_ts": "2026-12-02T11:00:00Z",
	})
	insertNode(t, db, "stale", "1.0.0.4", 1, map[string]any{
		"sessions": 5, "q": `{"proxy": false}`, "q_ip": "1.0.0.4", "q_ts": "2026-01-01T00:00:00Z",
	})
	insertNode(t, db, "moved", "1.0.0.5", 1, map[string]any{
		"sessions": 6, "q": `{"proxy": false}`, "q_ip": "9.9.9.9", "q_ts": "2026-12-02T11:00:00Z",
	})
	got, err := db.PickQualityBackfill(10, IPATTL, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("backfill=%v want 4", hosts(got))
	}
	if got[0].Host != "null-high" || got[1].Host != "null-low" {
		t.Fatalf("null profiles must come first by sessions desc: %v", hosts(got))
	}
}

func TestWALTruncateRunsCleanly(t *testing.T) {
	db := newTestDB(t)
	insertNode(t, db, "h", "1.1.1.1", 1, nil)
	var logs []string
	db.WALTruncate(func(s string) { logs = append(logs, s) })
	if len(logs) != 0 {
		t.Fatalf("unexpected checkpoint warnings: %v", logs)
	}
}
