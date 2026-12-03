package urnhub

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/anton1615/proxy-pool-collection-go/internal/store"
)

func testConfig(t *testing.T) *Config {
	t.Helper()
	dir := t.TempDir()
	cfg := Default(dir)
	cfg.Now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	cfg.Sleep = func(time.Duration) {}
	cfg.Log = func(string) {}
	return cfg
}

func openTestDB(t *testing.T, cfg *Config) *store.DB {
	t.Helper()
	db, err := store.Open(cfg.DBPath, Schema)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestOpenDBUsesDeleteJournal(t *testing.T) {
	cfg := testConfig(t)
	db, err := OpenDB(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var mode string
	if err := db.Do(func(conn *sql.DB) error {
		return conn.QueryRow("PRAGMA journal_mode").Scan(&mode)
	}); err != nil {
		t.Fatal(err)
	}
	if mode != "wal" {
		t.Fatalf("journal_mode = %q, want wal", mode)
	}
}

func TestSchemaColumnsMatchPython(t *testing.T) {
	cfg := testConfig(t)
	db := openTestDB(t, cfg)
	want := map[string][]string{
		"providers": {"client_id", "cc", "city", "region", "tier", "bps",
			"first_seen", "last_seen", "last_changed", "sp_ewma", "sp_n",
			"sp_last", "sp_ts", "sp_fail", "u_ok", "alive", "rtt_ms", "exit_ip"},
		"exits": {"ip", "cc", "isp", "org", "risk", "ts"},
		"runs":  {"ts", "wall", "fetched", "total", "online", "open_n"},
		"meta":  {"key", "value"},
	}
	err := db.Do(func(conn *sql.DB) error {
		for table, cols := range want {
			rows, err := conn.Query("PRAGMA table_info(" + table + ")")
			if err != nil {
				return err
			}
			var got []string
			for rows.Next() {
				var cid int
				var name, typ string
				var notnull, pk int
				var dflt any
				if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
					rows.Close()
					return err
				}
				got = append(got, name)
			}
			rows.Close()
			if fmt.Sprint(got) != fmt.Sprint(cols) {
				return fmt.Errorf("%s columns = %v, want %v", table, got, cols)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func insertProvider(t *testing.T, db *store.DB, id, cc string,
	lastSeen float64, sp any, fail int, exitIP any) {
	t.Helper()
	err := db.Do(func(conn *sql.DB) error {
		_, err := conn.Exec(
			`INSERT INTO providers(client_id,cc,city,region,tier,bps,first_seen,
			   last_seen,last_changed,sp_ewma,sp_ts,sp_fail,exit_ip)
			 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			id, cc, "city", "region", 2, 100, lastSeen, lastSeen, lastSeen,
			sp, lastSeen, fail, exitIP)
		return err
	})
	if err != nil {
		t.Fatalf("insert %s: %v", id, err)
	}
}

func TestPublishShrinkGuardKeepsPrevious(t *testing.T) {
	cfg := testConfig(t)
	db := openTestDB(t, cfg)
	roundStart := float64(cfg.Now().Unix())
	// 100 fresh providers in the DB, but the previous open file has 100 and
	// we force the new set below 50% by making most of them stale.
	for i := 0; i < 10; i++ {
		insertProvider(t, db, fmt.Sprintf("p%02d", i), "US", roundStart, 5.0, 0, nil)
	}
	prev := OpenDoc{UpdatedAt: 1, Providers: make([]OpenProvider, 100)}
	for i := range prev.Providers {
		prev.Providers[i] = OpenProvider{ID: fmt.Sprintf("old%03d", i)}
	}
	if err := writeDoc(cfg.OpenPath, prev); err != nil {
		t.Fatal(err)
	}
	openN, err := Publish(context.Background(), cfg, db, roundStart)
	if err != nil {
		t.Fatal(err)
	}
	if openN != 100 {
		t.Fatalf("openN = %d, want retained 100", openN)
	}
	var got OpenDoc
	raw, err := os.ReadFile(cfg.OpenPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Providers) != 100 || got.Providers[0].ID != "old000" {
		t.Fatalf("previous open set was overwritten: %d providers", len(got.Providers))
	}
}

func writeDoc(path string, doc OpenDoc) error {
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o644)
}

func TestPublishFiltersAndFields(t *testing.T) {
	cfg := testConfig(t)
	db := openTestDB(t, cfg)
	now := float64(cfg.Now().Unix())
	insertProvider(t, db, "keep", "JP", now, 12.34, 2, "1.2.3.4")
	insertProvider(t, db, "stale", "JP", now-1000, 5.0, 0, nil)
	insertProvider(t, db, "dead", "JP", now, 5.0, DefaultDeadFails, nil)
	insertProvider(t, db, "risky", "JP", now, 5.0, 0, "9.9.9.9")
	err := db.Do(func(conn *sql.DB) error {
		_, err := conn.Exec("INSERT INTO exits VALUES(?,?,?,?,?,?)",
			"1.2.3.4", "JP", "isp", "org", 50, now)
		if err != nil {
			return err
		}
		_, err = conn.Exec("INSERT INTO exits VALUES(?,?,?,?,?,?)",
			"9.9.9.9", "JP", "isp", "org", 80, now)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	openN, err := Publish(context.Background(), cfg, db, now)
	if err != nil {
		t.Fatal(err)
	}
	if openN != 1 {
		t.Fatalf("openN = %d, want 1", openN)
	}
	raw, err := os.ReadFile(cfg.OpenPath)
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	if _, ok := generic["updated_at"]; !ok {
		t.Fatal("updated_at missing")
	}
	provs := generic["providers"].([]any)
	got := provs[0].(map[string]any)
	wantKeys := []string{"id", "cc", "city", "region", "sp", "risk", "fail", "sp_ts", "ip"}
	for _, k := range wantKeys {
		if _, ok := got[k]; !ok {
			t.Fatalf("field %q missing from %v", k, got)
		}
	}
	if got["id"] != "keep" || got["cc"] != "JP" || got["sp"].(float64) != 12.3 ||
		got["risk"].(float64) != 50 || got["fail"].(float64) != 2 ||
		got["ip"].(string) != "1.2.3.4" {
		t.Fatalf("unexpected provider payload: %v", got)
	}
}

func TestJwtCacheReusesLogin(t *testing.T) {
	cfg := testConfig(t)
	dir := t.TempDir()
	var logins int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth/login" {
			http.NotFound(w, r)
			return
		}
		logins++
		fmt.Fprintf(w, `{"network":{"by_jwt":"jwt-%d"}}`, logins)
	}))
	defer srv.Close()
	cfg.APIBase = srv.URL
	db := openTestDB(t, cfg)
	seedFile := filepath.Join(dir, "speed-pool.txt")
	if err := os.WriteFile(seedFile, []byte("seed-one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.SpeedPoolPath = seedFile
	cfg.PoolPath = filepath.Join(dir, "missing.txt")
	pool, err := NewJwtPool(context.Background(), cfg, db, []string{"seed-one"})
	if err != nil {
		t.Fatal(err)
	}
	jwt1, err := pool.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	jwt2, err := pool.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if jwt1 != jwt2 || logins != 1 {
		t.Fatalf("jwt1=%q jwt2=%q logins=%d, want one cached login", jwt1, jwt2, logins)
	}
	// A fresh pool reads the persisted [jwt, exp] pair from meta.
	var raw string
	if err := db.Do(func(conn *sql.DB) error {
		return conn.QueryRow("SELECT value FROM meta WHERE key='jwt_cache'").Scan(&raw)
	}); err != nil {
		t.Fatal(err)
	}
	var doc map[string][]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc["seed-one"]) != 2 {
		t.Fatalf("jwt_cache shape = %s", raw)
	}
}

func TestPageCountryPagesByExcludeIDs(t *testing.T) {
	cfg := testConfig(t)
	cfg.Page = 2
	var pages int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/login":
			fmt.Fprint(w, `{"network":{"by_jwt":"j"}}`)
		case "/network/find-providers2":
			pages++
			var body struct {
				Exclude []string `json:"exclude_client_ids"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body.Exclude) == 0 {
				fmt.Fprint(w, `{"providers":[{"client_id":"a","tier":1,"estimated_bytes_per_second":10,"location":{"city":"X","region":"R"}},{"client_id":"b"}]}`)
				return
			}
			if len(body.Exclude) == 2 {
				fmt.Fprint(w, `{"providers":[{"client_id":"c","location":{"city":"Y"}}]}`)
				return
			}
			fmt.Fprint(w, `{"providers":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	cfg.APIBase = srv.URL
	db := openTestDB(t, cfg)
	pool, err := NewJwtPool(context.Background(), cfg, db, []string{"seed"})
	if err != nil {
		t.Fatal(err)
	}
	loc := Location{LocationID: 7, CountryCode: "us"}
	n, err := PageCountry(context.Background(), cfg, db, pool, loc)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 || pages != 2 {
		t.Fatalf("n=%d pages=%d, want 3/2", n, pages)
	}
	var count int
	var cc, city string
	if err := db.Do(func(conn *sql.DB) error {
		if err := conn.QueryRow("SELECT COUNT(*) FROM providers").Scan(&count); err != nil {
			return err
		}
		return conn.QueryRow("SELECT cc, city FROM providers WHERE client_id='a'").Scan(&cc, &city)
	}); err != nil {
		t.Fatal(err)
	}
	if count != 3 || cc != "US" || city != "X" {
		t.Fatalf("count=%d cc=%q city=%q", count, cc, city)
	}
}

func TestRoundPublishesAndWritesRun(t *testing.T) {
	dir := t.TempDir()
	cfg := Default(dir)
	cfg.Now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	cfg.Sleep = func(time.Duration) {}
	cfg.Log = func(string) {}
	cfg.Page = 2
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/login":
			fmt.Fprint(w, `{"network":{"by_jwt":"j"}}`)
		case "/network/provider-locations":
			fmt.Fprint(w, `{"locations":[{"location_id":1,"location_type":"country","country_code":"jp","provider_count":9},{"location_id":2,"location_type":"region","provider_count":5}]}`)
		case "/network/find-providers2":
			var body struct {
				Exclude []string `json:"exclude_client_ids"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body.Exclude) == 0 {
				fmt.Fprint(w, `{"providers":[{"client_id":"a","tier":1,"estimated_bytes_per_second":20,"location":{"city":"Tokyo","region":"13"}}]}`)
				return
			}
			fmt.Fprint(w, `{"providers":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	cfg.APIBase = srv.URL
	if err := os.WriteFile(cfg.SpeedPoolPath, []byte("seed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := Round(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if st.Locations != 1 || st.Fetched != 1 || st.Open != 1 || st.Total != 1 || st.Online != 1 {
		t.Fatalf("stats = %+v", st)
	}
	raw, err := os.ReadFile(cfg.OpenPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc OpenDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Providers) != 1 || doc.Providers[0].ID != "a" || doc.Providers[0].CC != "JP" {
		t.Fatalf("open doc = %+v", doc)
	}
	db, err := store.Open(cfg.DBPath, Schema)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var fetched, openN int
	if err := db.Do(func(conn *sql.DB) error {
		return conn.QueryRow("SELECT fetched, open_n FROM runs").Scan(&fetched, &openN)
	}); err != nil {
		t.Fatal(err)
	}
	if fetched != 1 || openN != 1 {
		t.Fatalf("runs fetched=%d open=%d", fetched, openN)
	}
}
