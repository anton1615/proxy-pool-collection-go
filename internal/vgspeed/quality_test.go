package vgspeed

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAssessQualityRules(t *testing.T) {
	got := AssessQuality(IPARow{ISP: "Contabo GmbH", Proxy: true, Hosting: true, Type: "hosting"})
	if got.Risk != 85 || got.Clean != 15 || got.Grade != "risk" {
		t.Fatalf("hosting row=%+v", got)
	}
	mobile := AssessQuality(IPARow{ISP: "T-Mobile", Proxy: true, Mobile: true, Type: "mobile"})
	if mobile.Risk != 25 || mobile.Grade != "mid" {
		t.Fatalf("mobile row=%+v", mobile)
	}
	isp := AssessQuality(IPARow{ISP: "Comcast", Type: "isp"})
	if isp.Risk != 0 || isp.Grade != "clean" || isp.Kind != "isp" {
		t.Fatalf("isp row=%+v", isp)
	}
	business := AssessQuality(IPARow{Type: "business"})
	if business.Risk != 6 {
		t.Fatalf("business row=%+v", business)
	}
	keyword := AssessQuality(IPARow{ISP: "DigitalOcean LLC"})
	if keyword.Risk != 15 {
		t.Fatalf("keyword row=%+v", keyword)
	}
	if AssessQuality(IPARow{}) == nil {
		t.Fatal("empty row must still produce a profile")
	}
	if AssessQuality(IPARow{Type: "Isp", Proxy: true}).Kind != "isp" {
		t.Fatal("kind must be lowercased")
	}
}

func TestRecompute(t *testing.T) {
	p := &Profile{Proxy: true, Hosting: true, Kind: "isp", ISP: "Hetzner"}
	Recompute(p)
	if p.Risk != 85 || p.Clean != 15 || p.Grade != "risk" {
		t.Fatalf("recomputed=%+v", p)
	}
	p2 := &Profile{Kind: "isp", ISP: "Comcast"}
	Recompute(p2)
	if p2.Risk != 0 {
		t.Fatalf("clean isp=%+v", p2)
	}
}

func TestParseCIDRsAndMerge(t *testing.T) {
	text := "203.0.113.0/25\n203.0.113.128/25\n198.51.100.0/24\n# comment\nbad\n"
	merged := MergeRanges(ParseCIDRs(text))
	if len(merged) != 2 {
		t.Fatalf("merged=%v", merged)
	}
	r := NewRanges(merged)
	for _, ip := range []string{"203.0.113.0", "203.0.113.5", "203.0.113.128", "203.0.113.255", "198.51.100.1"} {
		if !r.Has(ip) {
			t.Errorf("%s should be in range", ip)
		}
	}
	for _, ip := range []string{"203.0.114.0", "198.51.101.1", "nonsense"} {
		if r.Has(ip) {
			t.Errorf("%s should not be in range", ip)
		}
	}
}

func TestRefreshX4WritesCache(t *testing.T) {
	cfg := Defaults()
	cfg.Base = t.TempDir()
	cfg.X4Path = filepath.Join(cfg.Base, "x4ranges.json")
	rt := testRuntime()
	rt.HTTP = fakeHTTP(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "datacenter") {
			return jsonResponse(200, "203.0.113.0/24\n"), nil
		}
		return jsonResponse(200, "198.51.100.0/24\n198.51.100.0/25\n"), nil
	})
	data, err := RefreshX4(context.Background(), cfg, rt)
	if err != nil {
		t.Fatal(err)
	}
	if len(data.VPN) != 1 || len(data.DC) != 1 || data.TS == "" {
		t.Fatalf("data=%+v", data)
	}
	loaded := LoadX4(cfg.X4Path)
	if len(loaded.VPN) != 1 || !NewRanges(loaded.VPN).Has("198.51.100.7") {
		t.Fatalf("loaded=%+v", loaded)
	}
}

func runQualityFixture(t *testing.T) (*DB, *Runtime, []Target, Config) {
	t.Helper()
	db := newTestDB(t)
	insertNode(t, db, "h1", "8.8.8.8", 1, map[string]any{"sessions": 10, "score": 90})
	cfg := Defaults()
	cfg.IPABatch = 100
	cfg.IPABatchMinGap = 0
	rt := testRuntime()
	targets, err := db.PickQualityBackfill(10, IPATTL, rt.now())
	if err != nil || len(targets) != 1 {
		t.Fatalf("targets=%v err=%v", targets, err)
	}
	return db, rt, targets, cfg
}

func TestRunQualityWritesProfileAndLegacyRow(t *testing.T) {
	db, rt, targets, cfg := runQualityFixture(t)
	rt.HTTP = fakeHTTP(func(r *http.Request) (*http.Response, error) {
		return jsonResponse(200, `[{"query":"8.8.8.8","status":"success","isp":"Contabo","proxy":true,"hosting":true,"type":"hosting"}]`), nil
	})
	stats := RunQuality(context.Background(), db, cfg, rt, targets, X4Data{}, nil, nil, &Counters{})
	if stats.IPA != 1 || stats.Updated != 1 || stats.Vetoed != 0 {
		t.Fatalf("stats=%+v", stats)
	}
	var qRaw, qIP string
	if err := db.db.QueryRow("SELECT q, q_ip FROM nodes WHERE host='h1'").Scan(&qRaw, &qIP); err != nil {
		t.Fatal(err)
	}
	if qIP != "8.8.8.8" {
		t.Fatalf("q_ip=%q", qIP)
	}
	var q Profile
	if err := json.Unmarshal([]byte(qRaw), &q); err != nil {
		t.Fatal(err)
	}
	if !q.Proxy || !q.Hosting || q.Risk != 85 {
		t.Fatalf("profile=%+v raw=%s", q, qRaw)
	}
	if strings.Contains(qRaw, "scamalytics") || strings.Contains(qRaw, "veto") {
		t.Fatalf("internal fields leaked into q: %s", qRaw)
	}
	var qualityRaw string
	if err := db.db.QueryRow("SELECT q FROM quality WHERE ip='8.8.8.8'").Scan(&qualityRaw); err != nil {
		t.Fatal(err)
	}
	if qualityRaw != qRaw {
		t.Fatalf("quality.q=%s != nodes.q=%s", qualityRaw, qRaw)
	}
}

func TestRunQualityProxycheckMerge(t *testing.T) {
	db, rt, targets, cfg := runQualityFixture(t)
	rt.HTTP = fakeHTTP(func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(r.URL.Host, "proxycheck.io"):
			return jsonResponse(200, `{"8.8.8.8":{"risk":77,"type":"VPN"}}`), nil
		default:
			return jsonResponse(200, `[{"query":"8.8.8.8","status":"success","isp":"Residential ISP"}]`), nil
		}
	})
	counters := &Counters{}
	env := map[string]string{"PROXYCHECK_KEY": "k"}
	stats := RunQuality(context.Background(), db, cfg, rt, targets, X4Data{}, env, nil, counters)
	if stats.PC != 1 || counters.PC != 1 {
		t.Fatalf("stats=%+v counters=%+v", stats, counters)
	}
	var qRaw, pcType string
	var pcRisk int
	var q Profile
	if err := db.db.QueryRow("SELECT q, pc_type, pc_risk FROM nodes WHERE host='h1'").Scan(&qRaw, &pcType, &pcRisk); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal([]byte(qRaw), &q)
	if q.Risk != 77 || q.PType != "VPN" || pcType != "VPN" || pcRisk != 77 {
		t.Fatalf("q=%+v pcType=%s pcRisk=%d", q, pcType, pcRisk)
	}
	if got := db.CounterGet(DayKey("pc_calls", rt.now())); got != 1 {
		t.Fatalf("pc_calls=%d", got)
	}
}

func TestRunQualityScamalyticsIsInternalVetoOnly(t *testing.T) {
	db, rt, targets, cfg := runQualityFixture(t)
	rt.HTTP = fakeHTTP(func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(r.URL.Host, "scamalytics"):
			return jsonResponse(200, `{"scamalytics":{"scamalytics_score":90,`+
				`"scamalytics_proxy":{"is_resproxy":true,"is_vpn":true,"is_datacenter":false},`+
				`"credits":{"remaining":42}}}`), nil
		default:
			return jsonResponse(200, `[{"query":"8.8.8.8","status":"success","isp":"Residential ISP"}]`), nil
		}
	})
	counters := &Counters{}
	env := map[string]string{"SCAMALYTICS_KEY": "k"}
	stats := RunQuality(context.Background(), db, cfg, rt, targets, X4Data{}, nil, env, counters)
	if stats.SA != 1 || stats.Vetoed != 1 {
		t.Fatalf("stats=%+v", stats)
	}
	if stats.SACredits != float64(42) {
		t.Fatalf("credits=%v", stats.SACredits)
	}
	var qRaw string
	var veto, saScore, saRes, saVPN int
	if err := db.db.QueryRow("SELECT q, veto, sa_score, sa_resproxy, sa_vpn FROM nodes WHERE host='h1'").
		Scan(&qRaw, &veto, &saScore, &saRes, &saVPN); err != nil {
		t.Fatal(err)
	}
	if veto != 1 || saScore != 90 || saRes != 1 || saVPN != 1 {
		t.Fatalf("veto=%d sa_score=%d res=%d vpn=%d", veto, saScore, saRes, saVPN)
	}
	if strings.Contains(qRaw, "scamalytics") || strings.Contains(qRaw, "90") {
		t.Fatalf("scamalytics leaked into q: %s", qRaw)
	}
	if got := db.CounterGet(DayKey("sa_calls", rt.now())); got != 1 {
		t.Fatalf("sa_calls=%d", got)
	}
}

func TestLoadX4MissingReturnsEmpty(t *testing.T) {
	data := LoadX4(filepath.Join(t.TempDir(), "missing.json"))
	if data.TS != "" || len(data.VPN) != 0 {
		t.Fatalf("data=%+v", data)
	}
	if err := os.WriteFile(filepath.Join(t.TempDir(), "bad.json"), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAgeSUsesUTCFormat(t *testing.T) {
	if _, ok := ageS("2026-12-02T12:00:00Z", time.Date(2026, 12, 2, 13, 0, 0, 0, time.UTC)); !ok {
		t.Fatal("valid timestamp rejected")
	}
	age, ok := ageS("2026-12-02T12:00:00Z", time.Date(2026, 12, 2, 13, 0, 0, 0, time.UTC))
	if !ok || age != 3600 {
		t.Fatalf("age=%v ok=%v", age, ok)
	}
	if _, ok := ageS("garbage", time.Now()); ok {
		t.Fatal("garbage accepted")
	}
	if _, ok := ageS("", time.Now()); ok {
		t.Fatal("empty accepted")
	}
}
