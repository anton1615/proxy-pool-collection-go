package urnspeed

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/anton1615/proxy-pool-collection-go/internal/store"
	"github.com/anton1615/proxy-pool-collection-go/internal/urnhub"
)

func TestParseCurlMedian(t *testing.T) {
	out := "0.1 0.15 200000 200\n" +
		"0.5 2.5 8000000 200\n" +
		"0.5 4.5 8000000 200\n" +
		"0.5 1.5 8000000 200\n"
	mbps, bytes, ok := ParseCurl(out)
	if !ok {
		t.Fatal("ParseCurl reported no samples")
	}
	if mbps != 32 {
		t.Fatalf("mbps = %v, want 32", mbps)
	}
	if bytes != 200_000+3*8_000_000 {
		t.Fatalf("bytes = %d", bytes)
	}
	if _, _, ok := ParseCurl("0.1 0.2 100 500\n"); ok {
		t.Fatal("non-200 line must not count")
	}
}

func TestExitRisk(t *testing.T) {
	cases := []struct {
		in   ExitInfo
		want int
	}{
		{ExitInfo{ISP: "Comcast"}, 0},
		{ExitInfo{Hosting: true}, 25},
		{ExitInfo{Proxy: true, ISP: "Hetzner Hosting"}, 45 + 15},
		{ExitInfo{ISP: "Amazon Data Center", Mobile: true}, 0},
		{ExitInfo{Proxy: true, Hosting: true, ISP: "cloud vps"}, 45 + 25 + 15},
	}
	for _, c := range cases {
		if got := ExitRisk(c.in); got != c.want {
			t.Fatalf("ExitRisk(%+v) = %d, want %d", c.in, got, c.want)
		}
	}
}

// socksServer accepts SOCKS5 and always grants CONNECT.
func socksServer(t *testing.T, ln net.Listener) {
	t.Helper()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 3)
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				if _, err := c.Write([]byte{5, 0}); err != nil {
					return
				}
				head := make([]byte, 4)
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				var rest int
				switch head[3] {
				case 1:
					rest = 4 + 2
				case 4:
					rest = 16 + 2
				case 3:
					l := make([]byte, 1)
					if _, err := io.ReadFull(c, l); err != nil {
						return
					}
					rest = int(l[0]) + 2
				}
				if _, err := io.ReadFull(c, make([]byte, rest)); err != nil {
					return
				}
				_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
			}(conn)
		}
	}()
}

func TestSocksAliveAgainstFakeProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	socksServer(t, ln)
	port := ln.Addr().(*net.TCPAddr).Port
	alive, rtt := SocksAlive(port, 2*time.Second)
	if !alive {
		t.Fatal("SocksAlive = false, want true")
	}
	if rtt < 0 {
		t.Fatalf("rtt = %v", rtt)
	}
	// A listener that closes immediately must read as dead.
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadPort := dead.Addr().(*net.TCPAddr).Port
	dead.Close()
	if alive, _ := SocksAlive(deadPort, 200*time.Millisecond); alive {
		t.Fatal("closed port reported alive")
	}
}

func newTestConfig(t *testing.T) *Config {
	t.Helper()
	dir := t.TempDir()
	cfg := Default(dir)
	cfg.Now = time.Now
	cfg.Sleep = func(time.Duration) {}
	cfg.Log = func(string) {}
	cfg.PoolPath = filepath.Join(dir, "pool.txt")
	cfg.SpeedPoolPath = filepath.Join(dir, "speed-pool.txt")
	cfg.PoolDBPath = filepath.Join(dir, "db.sqlite")
	cfg.Urnproxy = "/nonexistent/urnproxy"
	return cfg
}

// seedHub writes the Python-shaped meta jwt cache and one provider row.
func seedHub(t *testing.T, cfg *Config) {
	t.Helper()
	db, err := store.Open(cfg.DBPath, urnhub.Schema)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	err = db.Do(func(conn *sql.DB) error {
		raw, err := json.Marshal(map[string][2]any{"seed": {"tok", 9_999_999_999.0}})
		if err != nil {
			return err
		}
		if _, err := conn.Exec("INSERT INTO meta VALUES('jwt_cache',?)", string(raw)); err != nil {
			return err
		}
		_, err = conn.Exec(
			`INSERT INTO providers(client_id,cc,last_seen,sp_fail)
			 VALUES('p1','US',?,0)`, float64(time.Now().Unix()))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.PoolPath, []byte("seed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPortSlotsOverridable(t *testing.T) {
	cfg := newTestConfig(t)
	cfg.Workers = 2
	cfg.PortBase = 31500
	seedHub(t, cfg)
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, want := range []int{31500, 31501} {
		if got := <-r.slots; got != want {
			t.Fatalf("slot = %d, want %d", got, want)
		} else {
			r.slots <- got
		}
	}
}

func TestBytesMetaRoundTrip(t *testing.T) {
	cfg := newTestConfig(t)
	seedHub(t, cfg)
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := metaSet(r.db, "bytes:2026-12-02", "12345"); err != nil {
		t.Fatal(err)
	}
	raw, ok, err := metaGet(r.db, "bytes:2026-12-02")
	if err != nil || !ok || raw != "12345" {
		t.Fatalf("metaGet = %q/%v/%v", raw, ok, err)
	}
}

func TestPoolReadOnly(t *testing.T) {
	cfg := newTestConfig(t)
	conn, err := sql.Open("sqlite", cfg.PoolDBPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(store.UrnSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(
		"INSERT INTO accounts(token,state,quota_left) VALUES('free-one','free',20000000000),('small','free',1),('used','assigned',20000000000)"); err != nil {
		t.Fatal(err)
	}
	conn.Close()

	got := poolFreeSeeds(cfg)
	if len(got) != 1 || got[0] != "free-one" {
		t.Fatalf("poolFreeSeeds = %v", got)
	}
	ro, err := openPoolReadOnly(cfg.PoolDBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if _, err := ro.Exec("INSERT INTO meta(key,value) VALUES('x','y')"); err == nil {
		t.Fatal("read-only pool DB accepted a write")
	}
}

func TestPickDueFreshnessAndCooldown(t *testing.T) {
	cfg := newTestConfig(t)
	seedHub(t, cfg)
	db, err := store.Open(cfg.DBPath, urnhub.Schema)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now()
	err = db.Do(func(conn *sql.DB) error {
		// max last_seen = 2000; 1000 is outside the 48h-ish slack.
		rows := []struct {
			id  string
			ls  float64
			sf  int
			spt any
		}{
			{"fresh-null", 2000, 0, nil},
			{"fresh-cool", 2000, DefaultFailMax, float64(now.Unix())},
			{"old", 1000, 0, nil},
		}
		for _, row := range rows {
			if _, err := conn.Exec("UPDATE providers SET last_seen=500 WHERE client_id='p1'"); err != nil {
				return err
			}
			if _, err := conn.Exec(
				"INSERT INTO providers(client_id,cc,last_seen,sp_fail,sp_ts) VALUES(?,?,?,?,?)",
				row.id, "US", row.ls, row.sf, row.spt); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	due, err := pickDue(db, 10, now, DefaultSlack, DefaultFailMax, DefaultFailCooldown)
	if err != nil {
		t.Fatal(err)
	}
	if len(due) == 0 || due[0] != "fresh-null" {
		t.Fatalf("due = %v, want fresh-null first", due)
	}
	for _, id := range due {
		if id == "old" || id == "fresh-cool" {
			t.Fatalf("due includes %s: %v", id, due)
		}
	}
}

type fakeChild struct {
	exited bool
	kill   func()
}

func (c *fakeChild) Exited() bool { return c.exited }
func (c *fakeChild) Kill() error {
	if c.kill != nil {
		c.kill()
	}
	return nil
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func TestProbeProviderWritesSpeed(t *testing.T) {
	cfg := newTestConfig(t)
	seedHub(t, cfg)
	cfg.Workers = 1
	cfg.PortBase = freePort(t)
	cfg.SpeedFraction = 1
	cfg.Random = func() float64 { return 0 }
	cfg.Alive = SocksAlive
	cfg.Measure = func(int) (float64, int64, bool) { return 42, 8000000, true }
	cfg.Exit = func(int) (ExitInfo, bool) {
		return ExitInfo{IP: "1.2.3.4", CountryCode: "US", Hosting: true}, true
	}
	cfg.Spawn = func(spec SpawnSpec) (Child, error) {
		ln, err := net.Listen("tcp", spec.Addr)
		if err != nil {
			return nil, err
		}
		socksServer(t, ln)
		return &fakeChild{kill: func() { ln.Close() }}, nil
	}
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	status, spent := r.ProbeProvider(context.Background(), "p1")
	if status[:2] != "ok" || spent != 8000000 {
		t.Fatalf("status=%q spent=%d", status, spent)
	}
	var sp float64
	var n, alive, fail int
	var ip string
	if err := r.db.Do(func(conn *sql.DB) error {
		return conn.QueryRow("SELECT sp_ewma, sp_n, alive, sp_fail, exit_ip FROM providers WHERE client_id='p1'").
			Scan(&sp, &n, &alive, &fail, &ip)
	}); err != nil {
		t.Fatal(err)
	}
	if sp != 42 || n != 1 || alive != 1 || fail != 0 || ip != "1.2.3.4" {
		t.Fatalf("row sp=%v n=%d alive=%d fail=%d ip=%q", sp, n, alive, fail, ip)
	}
	var risk int
	if err := r.db.Do(func(conn *sql.DB) error {
		return conn.QueryRow("SELECT risk FROM exits WHERE ip='1.2.3.4'").Scan(&risk)
	}); err != nil {
		t.Fatal(err)
	}
	if risk != 25 {
		t.Fatalf("risk = %d, want 25", risk)
	}
}

func TestProbeProviderLiveOnlyKeepsSpeed(t *testing.T) {
	cfg := newTestConfig(t)
	seedHub(t, cfg)
	cfg.Workers = 1
	cfg.PortBase = freePort(t)
	cfg.SpeedFraction = 0
	cfg.Random = func() float64 { return 1 }
	cfg.Measure = func(int) (float64, int64, bool) { t.Fatal("measure must not run"); return 0, 0, false }
	cfg.Exit = func(int) (ExitInfo, bool) { return ExitInfo{IP: "5.6.7.8"}, true }
	cfg.Spawn = func(spec SpawnSpec) (Child, error) {
		ln, err := net.Listen("tcp", spec.Addr)
		if err != nil {
			return nil, err
		}
		socksServer(t, ln)
		return &fakeChild{kill: func() { ln.Close() }}, nil
	}
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.db.Do(func(conn *sql.DB) error {
		_, err := conn.Exec("UPDATE providers SET sp_ewma=9 WHERE client_id='p1'")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	status, spent := r.ProbeProvider(context.Background(), "p1")
	if status[:4] != "live" || spent != cfg.LiveBytes {
		t.Fatalf("status=%q spent=%d", status, spent)
	}
	var sp float64
	var alive int
	if err := r.db.Do(func(conn *sql.DB) error {
		return conn.QueryRow("SELECT sp_ewma, alive FROM providers WHERE client_id='p1'").Scan(&sp, &alive)
	}); err != nil {
		t.Fatal(err)
	}
	if sp != 9 || alive != 1 {
		t.Fatalf("sp=%v alive=%d", sp, alive)
	}
}

func TestProbeProviderUnreachableMarksFail(t *testing.T) {
	cfg := newTestConfig(t)
	seedHub(t, cfg)
	cfg.Workers = 1
	cfg.PortBase = freePort(t)
	cfg.ReadyTimeout = 30 * time.Millisecond
	cfg.Spawn = func(SpawnSpec) (Child, error) { return &fakeChild{}, nil }
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	status, spent := r.ProbeProvider(context.Background(), "p1")
	if status != "noreach" || spent != cfg.LiveBytes {
		t.Fatalf("status=%q spent=%d", status, spent)
	}
	var fail, alive int
	if err := r.db.Do(func(conn *sql.DB) error {
		return conn.QueryRow("SELECT sp_fail, alive FROM providers WHERE client_id='p1'").Scan(&fail, &alive)
	}); err != nil {
		t.Fatal(err)
	}
	if fail != 1 || alive != 0 {
		t.Fatalf("fail=%d alive=%d", fail, alive)
	}
}

func TestMergeEnvOverrides(t *testing.T) {
	got := mergeEnv([]string{"A=1", "B=2", "A=3"}, map[string]string{"B": "9", "C": "4"})
	set := map[string]string{}
	for _, ent := range got {
		k, _, _ := strings.Cut(ent, "=")
		set[k] = ent
	}
	if set["A"] != "A=1" || set["B"] != "B=9" || set["C"] != "C=4" {
		t.Fatalf("mergeEnv = %v", got)
	}
	if len(got) != 3 {
		t.Fatalf("duplicate keys remain: %v", got)
	}
}

func TestLastClientIDAndTailOffset(t *testing.T) {
	log := "stage: authclient\nmy clientID: 01a1\nold noise\nmy clientID: 01b2\nsocks5 server is listening\n"
	if got := lastClientID(log); got != "01b2" {
		t.Fatalf("lastClientID = %q, want 01b2", got)
	}
	if got := lastClientID("auth network client failed: Client limit exceeded.\n"); got != "" {
		t.Fatalf("lastClientID on failure = %q, want empty", got)
	}
	if got := lastClientID("my clientID: 01c3\n"); got != "01c3" {
		t.Fatalf("lastClientID trailing = %q, want 01c3", got)
	}

	path := filepath.Join(t.TempDir(), "adapter.log")
	if err := os.WriteFile(path, []byte("my clientID: 01dead\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	offset := fileSize(path)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("my clientID: 01live\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if got := lastClientID(adapterTail(path, offset)); got != "01live" {
		t.Fatalf("adapterTail last id = %q, want 01live", got)
	}
}
