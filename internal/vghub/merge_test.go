package vghub

import (
	"testing"
)

func TestMergePriority(t *testing.T) {
	records := map[string][]Node{
		"vpngate_official": {{"host": "h1.example", "ip": "1.1.1.1", "sessions": int64(5)}},
		"vpngate_csv":      {{"host": "h1.example", "ip": "2.2.2.2", "sessions": int64(9), "city": "Osaka"}},
		"inbox":            {{"host": "h1.example", "city": "Inbox", "operator": "low"}},
	}
	merged := MergeRound(records, "2026-12-02T00:00:00Z")
	e := merged["h1.example"]
	if e == nil {
		t.Fatal("host missing")
	}
	if strOf(e.fields["ip"]) != "1.1.1.1" {
		t.Fatalf("priority ip: %+v", e.fields)
	}
	if toInt(e.fields["sessions"], 0) != 5 {
		t.Fatalf("first-writer-wins sessions: %+v", e.fields)
	}
	if strOf(e.fields["city"]) != "Osaka" {
		t.Fatalf("csv city should beat inbox: %+v", e.fields)
	}
	if strOf(e.fields["operator"]) != "low" {
		t.Fatalf("only inbox has operator: %+v", e.fields)
	}
	if !e.sources["vpngate_official"] || !e.sources["vpngate_csv"] || !e.sources["inbox"] {
		t.Fatalf("sources: %+v", e.sources)
	}
}

func TestCountryBackfill(t *testing.T) {
	records := map[string][]Node{
		"vpngate_csv": {
			{"host": "a.example", "country": "jp", "country_long": "Japan"},
			{"host": "b.example", "country_long": "Japan"},
		},
	}
	merged := MergeRound(records, "s")
	ApplyCountryBackfill(merged)
	if strOf(merged["b.example"].fields["country"]) != "JP" {
		t.Fatalf("backfill: %+v", merged["b.example"].fields)
	}
}

func TestMergeStoreKeepsMissingAndDaemonState(t *testing.T) {
	nodes := NewNodes()
	old := BuildNode("old.example", map[string]any{"ip": "1.1.1.1", "sessions": int64(1)},
		map[string]bool{"1.1.1.1": true}, map[string]bool{"vpngate_csv": true},
		map[string]string{"vpngate_csv": "old"}, "2026-12-01T00:00:00Z",
		"2026-12-01T00:00:00Z", "2026-12-01T00:00:00Z")
	old["alive"] = int64(1)
	old["score_own"] = int64(500)
	old["u_ewma"] = 0.9
	old["sp_ewma"] = 2.0
	old["q"] = `{"risk": 1}`
	nodes.Set("old.example", old)
	gone := BuildNode("gone.example", map[string]any{"ip": "3.3.3.3"},
		map[string]bool{"3.3.3.3": true}, map[string]bool{"inbox": true},
		map[string]string{"inbox": "old"}, "2026-12-01T00:00:00Z",
		"2026-12-01T00:00:00Z", "2026-12-01T00:00:00Z")
	nodes.Set("gone.example", gone)

	records := map[string][]Node{
		"vpngate_csv": {{"host": "old.example", "ip": "1.1.1.1", "sessions": int64(2)}},
		"inbox":       {{"host": "new.example", "ip": "2.2.2.2"}},
	}
	merged := MergeRound(records, "2026-12-02T00:00:00Z")
	out, added, updated, unchanged, missing := MergeStore(nodes, merged, "2026-12-02T00:00:00Z")
	if added != 1 || updated != 1 || unchanged != 0 || missing != 1 {
		t.Fatalf("counts added=%d updated=%d unchanged=%d missing=%d", added, updated, unchanged, missing)
	}
	if _, ok := out.Get("gone.example"); !ok {
		t.Fatal("missing node must be kept")
	}
	got, _ := out.Get("old.example")
	if toInt(got["sessions"], 0) != 2 {
		t.Fatalf("merged sessions: %+v", got)
	}
	if toInt(got["alive"], 0) != 1 || toInt(got["score_own"], 0) != 500 ||
		toFloat(got["u_ewma"], 0) != 0.9 || toFloat(got["sp_ewma"], 0) != 2.0 ||
		strOf(got["q"]) != `{"risk": 1}` {
		t.Fatalf("carry fields lost: %+v", got)
	}
	if strOf(got["last_changed"]) != "2026-12-02T00:00:00Z" {
		t.Fatalf("last_changed: %+v", got)
	}
}

func TestMergeStoreUnchangedKeepsLastChanged(t *testing.T) {
	nodes := NewNodes()
	old := BuildNode("h.example", map[string]any{"ip": "1.1.1.1"},
		map[string]bool{"1.1.1.1": true}, map[string]bool{"vpngate_csv": true},
		map[string]string{"vpngate_csv": "s"}, "2026-12-01T00:00:00Z",
		"2026-12-01T00:00:00Z", "2026-12-01T12:00:00Z")
	nodes.Set("h.example", old)
	records := map[string][]Node{"vpngate_csv": {{"host": "h.example", "ip": "1.1.1.1"}}}
	merged := MergeRound(records, "2026-12-02T00:00:00Z")
	out, added, updated, unchanged, _ := MergeStore(nodes, merged, "2026-12-02T00:00:00Z")
	if added != 0 || updated != 0 || unchanged != 1 {
		t.Fatalf("counts %d %d %d", added, updated, unchanged)
	}
	got, _ := out.Get("h.example")
	if strOf(got["last_changed"]) != "2026-12-01T12:00:00Z" || strOf(got["last_seen"]) != "2026-12-02T00:00:00Z" {
		t.Fatalf("timestamps: %+v", got)
	}
}

func TestSourceOrderAndPriorities(t *testing.T) {
	want := []string{"vpngate_official", "vpngate_csv", "giamping", "giamping_gp", "inbox"}
	if len(SourceOrder) != len(want) {
		t.Fatalf("source order: %v", SourceOrder)
	}
	for i := range want {
		if SourceOrder[i] != want[i] {
			t.Fatalf("source order[%d]=%s want %s", i, SourceOrder[i], want[i])
		}
	}
	fetchWant := []string{"vpngate_official", "vpngate_csv", "giamping", "inbox"}
	if len(FetchSources) != len(fetchWant) {
		t.Fatalf("fetch order: %v", FetchSources)
	}
	for i := range fetchWant {
		if FetchSources[i] != fetchWant[i] {
			t.Fatalf("fetch order[%d]=%s want %s", i, FetchSources[i], fetchWant[i])
		}
	}
	if sourcePriority["vpngate_official"] <= sourcePriority["vpngate_csv"] ||
		sourcePriority["giamping"] <= sourcePriority["giamping_gp"] {
		t.Fatalf("priority table: %+v", sourcePriority)
	}
}
