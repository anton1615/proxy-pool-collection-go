package urn

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

// pythonSchemaSQL is copied verbatim from urnpool.py, including the cooldown
// ledger the live 2029-line file added.
const pythonSchemaSQL = `
CREATE TABLE IF NOT EXISTS accounts (
    token       TEXT PRIMARY KEY,
    network_id  TEXT NOT NULL DEFAULT '',
    network_name TEXT NOT NULL DEFAULT '',
    quota_max   INTEGER NOT NULL DEFAULT 0,
    quota_left  INTEGER NOT NULL DEFAULT 0,
    quota_reset TEXT NOT NULL DEFAULT '',
    state       TEXT NOT NULL DEFAULT 'free',
    assigned_to TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS instances (
    uid           TEXT PRIMARY KEY,
    public_port   INTEGER NOT NULL UNIQUE,
    internal_port INTEGER NOT NULL,
    country       TEXT NOT NULL DEFAULT '',
    proxy         TEXT NOT NULL DEFAULT '',
    tokens        TEXT NOT NULL DEFAULT '[]',
    created_at    REAL NOT NULL DEFAULT 0,
    rotated_at    REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cooldown (
    uid    TEXT NOT NULL,
    target TEXT NOT NULL,
    ip     TEXT,
    prefix INTEGER,
    until  REAL NOT NULL,
    PRIMARY KEY (uid, target)
);`

func openRaw(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Ping(); err != nil {
		t.Fatal(err)
	}
	return db
}

type columnInfo struct {
	CID     int
	Name    string
	Type    string
	NotNull int
	Default sql.NullString
	PK      int
}

func tableInfo(t *testing.T, db *sql.DB, table string) []columnInfo {
	t.Helper()
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []columnInfo
	for rows.Next() {
		var c columnInfo
		if err := rows.Scan(&c.CID, &c.Name, &c.Type, &c.NotNull, &c.Default, &c.PK); err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

func TestSchemaMatchesPython(t *testing.T) {
	goPath := filepath.Join(t.TempDir(), "go.sqlite")
	st, err := openStore(goPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pyPath := filepath.Join(t.TempDir(), "py.sqlite")
	py := openRaw(t, pyPath)
	if _, err := py.Exec(pythonSchemaSQL); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"accounts", "instances", "meta", "cooldown"} {
		got := tableInfo(t, openRaw(t, goPath), table)
		want := tableInfo(t, py, table)
		if len(got) != len(want) {
			t.Fatalf("%s columns: got %d want %d", table, len(got), len(want))
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("%s column %d: got %+v want %+v", table, i, got[i], want[i])
			}
		}
	}
}

func TestReadsPythonWrittenDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "py.sqlite")
	py := openRaw(t, path)
	if _, err := py.Exec(pythonSchemaSQL); err != nil {
		t.Fatal(err)
	}
	if _, err := py.Exec(`
		INSERT INTO accounts VALUES
			('seed-a','net-1','Alpha',100,42,'2026-12-03T00:00:00Z','assigned','node1'),
			('seed-b','net-2','Beta',0,0,'','free','');
		INSERT INTO instances VALUES
			('node1',21001,31001,'JP','prov-1','["seed-a"]',1000.5,1001.25);
		INSERT INTO meta VALUES ('public_port','21002');
		INSERT INTO cooldown VALUES ('node1','1.2.3.4','1.2.3.4',24,2000.0);
	`); err != nil {
		t.Fatal(err)
	}
	st, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	accounts, err := st.accounts()
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 2 {
		t.Fatalf("accounts: %+v", accounts)
	}
	byToken := map[string]Account{}
	for _, a := range accounts {
		byToken[a.Token] = a
	}
	if a := byToken["seed-a"]; a.QuotaMax != 100 || a.QuotaLeft != 42 || a.State != "assigned" || a.AssignedTo != "node1" {
		t.Fatalf("account read: %+v", a)
	}
	insts, err := st.instances()
	if err != nil {
		t.Fatal(err)
	}
	if len(insts) != 1 || insts[0].UID != "node1" || insts[0].PublicPort != 21001 ||
		insts[0].Country != "JP" || insts[0].Proxy != "prov-1" ||
		len(insts[0].Tokens) != 1 || insts[0].Tokens[0] != "seed-a" ||
		insts[0].CreatedAt != 1000.5 || insts[0].RotatedAt != 1001.25 {
		t.Fatalf("instance read: %+v", insts)
	}
	st.ports.Free = func(int) bool { return true } // the test host may hold 21002
	if port, err := st.nextPort("public_port", 21000); err != nil || port != 21002 {
		t.Fatalf("nextPort = %d, %v", port, err)
	}
	if port, err := st.nextPort("public_port", 21000); err != nil || port != 21003 {
		t.Fatalf("nextPort second = %d, %v", port, err)
	}
	cools, err := st.cooldowns("node1", 1500)
	if err != nil || len(cools) != 1 {
		t.Fatalf("cooldowns: %+v %v", cools, err)
	}
	if cools[0].Target != "1.2.3.4" || !cools[0].HasIP || cools[0].Prefix != 24 || cools[0].Until != 2000 {
		t.Fatalf("cooldown read: %+v", cools[0])
	}
	if cools, err := st.cooldowns("node1", 2500); err != nil || len(cools) != 0 {
		t.Fatalf("expired cooldown should not match: %+v %v", cools, err)
	}
}

func TestWritesAreReadableWithPythonSchemaQueries(t *testing.T) {
	opts := testOptions(t)
	st, err := openStore(opts.DB)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.upsertAccount(Account{Token: "seed-x", NetworkID: "n", NetworkName: "X", State: "free"}); err != nil {
		t.Fatal(err)
	}
	if err := st.setAccountQuota("seed-x", 10, 5, "reset"); err != nil {
		t.Fatal(err)
	}
	inst := &Instance{UID: "n1", PublicPort: 21001, InternalPort: 31001,
		Country: "JP", Proxy: "p1", Tokens: []string{"seed-x"}, CreatedAt: 1.5, RotatedAt: 2.5}
	if err := st.putInstance(inst); err != nil {
		t.Fatal(err)
	}
	ip := "5.6.7.8"
	prefix := 24
	if err := st.putCooldown("n1", "5.6.7.8", &ip, &prefix, 999, 100); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	raw := openRaw(t, opts.DB)
	var token, state string
	var quotaMax, quotaLeft int
	if err := raw.QueryRow(`SELECT token, state, quota_max, quota_left FROM accounts`).
		Scan(&token, &state, &quotaMax, &quotaLeft); err != nil {
		t.Fatal(err)
	}
	if token != "seed-x" || state != "free" || quotaMax != 10 || quotaLeft != 5 {
		t.Fatalf("account row: %s %s %d %d", token, state, quotaMax, quotaLeft)
	}
	var uid, country, proxy, tokens string
	var publicPort, internalPort int
	var createdAt, rotatedAt float64
	if err := raw.QueryRow(`SELECT uid,country,proxy,tokens,public_port,internal_port,created_at,rotated_at FROM instances`).
		Scan(&uid, &country, &proxy, &tokens, &publicPort, &internalPort, &createdAt, &rotatedAt); err != nil {
		t.Fatal(err)
	}
	if uid != "n1" || country != "JP" || proxy != "p1" || tokens != `["seed-x"]` ||
		publicPort != 21001 || internalPort != 31001 || createdAt != 1.5 || rotatedAt != 2.5 {
		t.Fatalf("instance row: %s %s %s %s %d %d %f %f", uid, country, proxy, tokens,
			publicPort, internalPort, createdAt, rotatedAt)
	}
	var target, coolIP string
	var coolPrefix int
	var until float64
	if err := raw.QueryRow(`SELECT target, ip, prefix, until FROM cooldown`).
		Scan(&target, &coolIP, &coolPrefix, &until); err != nil {
		t.Fatal(err)
	}
	if target != "5.6.7.8" || coolIP != "5.6.7.8" || coolPrefix != 24 || until != 999 {
		t.Fatalf("cooldown row: %s %s %d %f", target, coolIP, coolPrefix, until)
	}
}

func TestAccountQuotaStateCaseMatchesLiveSQL(t *testing.T) {
	opts := testOptions(t)
	st, err := openStore(opts.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.upsertAccount(Account{Token: "seed-q", NetworkID: "n", NetworkName: "Q", State: "dead"}); err != nil {
		t.Fatal(err)
	}
	if err := st.setAccountQuota("seed-q", 10, 3, "r"); err != nil {
		t.Fatal(err)
	}
	accounts, _ := st.accounts()
	if accounts[0].State != "free" {
		t.Fatalf("dead account with quota left must revive: %+v", accounts[0])
	}
	if err := st.setAccountQuota("seed-q", 10, 0, "r"); err != nil {
		t.Fatal(err)
	}
	accounts, _ = st.accounts()
	if accounts[0].State != "dead" {
		t.Fatalf("zero quota must mark dead: %+v", accounts[0])
	}
}

func TestJWTCacheSurvivesReopen(t *testing.T) {
	opts := testOptions(t)
	st, err := openStore(opts.DB)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.putJWT("seed-a", jwtRecord{ByJWT: "jwt-1", ExpiresAt: 12345}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	st2, err := openStore(opts.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	rec, ok, err := st2.getJWT("seed-a")
	if err != nil || !ok || rec.ByJWT != "jwt-1" || rec.ExpiresAt != 12345 {
		t.Fatalf("jwt cache: %+v %v %v", rec, ok, err)
	}
	if _, ok, _ := st2.getJWT("seed-missing"); ok {
		t.Fatal("missing jwt reported found")
	}
}
