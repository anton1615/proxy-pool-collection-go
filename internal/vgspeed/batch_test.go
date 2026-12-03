package vgspeed

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunBatchMeasuresAndWrites(t *testing.T) {
	db := newTestDB(t)
	insertNode(t, db, "h1", "8.8.8.8", 1, map[string]any{"tcp_port": 443, "cc": "jp"})
	dir := t.TempDir()
	cfg := Defaults()
	cfg.WorkDir = filepath.Join(dir, "work")
	cfg.Alive = filepath.Join(dir, "alive-nodes.json")
	cfg.Publish = filepath.Join(dir, "hub-nodes.json")
	cfg.GPCfg = filepath.Join(dir, "gp.json")
	cfg.BasePort = 34100
	cfg.MihomoStartup = 0
	cfg.Parallel = 2
	nodeJSON := `{"nodes":[{"ip":"8.8.8.8","cc":"jp","k":"t","p":443,"tcp_port":443}]}`
	for _, p := range []string{cfg.Alive, cfg.Publish} {
		if err := os.WriteFile(p, []byte(nodeJSON), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(cfg.GPCfg, []byte(`{"ca":"CA","username":"u","password":"p"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	targets, err := db.PickTargetsCooldown(10, 5, 86400, 7200, nil, fixedNow)
	if err != nil || len(targets) != 1 {
		t.Fatalf("targets=%v err=%v", targets, err)
	}

	rt := testRuntime()
	proc := &procStub{alive: true}
	var runArgs []string
	rt.Runner = &runnerStub{
		startFn: func(context.Context, string, []string, string, string) (Proc, error) {
			return proc, nil
		},
		runFn: func(_ context.Context, _ string, args []string, _ time.Duration) ([]byte, bool, error) {
			runArgs = args
			return []byte("S1 200 8000000 1.0 0.0 1\n" +
				"S2 200 8000000 2.0 0.0 0\n" +
				"S3 200 8000000 3.0 0.0 0\n"), false, nil
		},
	}
	rt.HTTP = fakeHTTP(func(r *http.Request) (*http.Response, error) {
		return jsonResponse(200, `{"name":"peer","yaml":"  - name: \"peer\"\n    type: openvpn\n    server: 1.1.1.1\n    port: 1\n    proto: udp\n"}`), nil
	})
	RunBatch(context.Background(), db, cfg, rt, targets)

	var ewma float64
	var n, fail int
	if err := db.db.QueryRow("SELECT sp_ewma, sp_n, sp_fail FROM nodes WHERE host='h1'").
		Scan(&ewma, &n, &fail); err != nil {
		t.Fatal(err)
	}
	if ewma != 32 || n != 1 || fail != 0 {
		t.Fatalf("speed row ewma=%v n=%d fail=%d", ewma, n, fail)
	}
	if !proc.stopped {
		t.Fatal("mihomo was not stopped after the batch")
	}
	joined := strings.Join(runArgs, " ")
	if !strings.Contains(joined, "-x http://127.0.0.1:34100") {
		t.Fatalf("measurement used wrong port: %s", joined)
	}
	cfgBody, err := os.ReadFile(filepath.Join(cfg.WorkDir, "speed.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(cfgBody)
	for _, want := range []string{
		"port: 34100", "SRC-PORT,34100,SP-G1", `name: "VG-JP-8.8.8.8"`,
		"server: 8.8.8.8", "port: 443", "proto: tcp",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("speed.yaml missing %q:\n%s", want, text)
		}
	}
}

func TestRunBatchSkipsWhenNoTemplate(t *testing.T) {
	db := newTestDB(t)
	insertNode(t, db, "h1", "8.8.8.8", 1, nil)
	dir := t.TempDir()
	cfg := Defaults()
	cfg.WorkDir = filepath.Join(dir, "work")
	cfg.Alive = filepath.Join(dir, "missing.json")
	cfg.Publish = filepath.Join(dir, "missing2.json")
	cfg.GPCfg = filepath.Join(dir, "missing-gp.json")
	cfg.MihomoStartup = 0
	targets, _ := db.PickTargetsCooldown(10, 5, 86400, 7200, nil, fixedNow)
	rt := testRuntime()
	started := false
	rt.Runner = &runnerStub{startFn: func(context.Context, string, []string, string, string) (Proc, error) {
		started = true
		return &procStub{alive: true}, nil
	}}
	rt.HTTP = fakeHTTP(func(r *http.Request) (*http.Response, error) {
		return jsonResponse(404, `{}`), nil
	})
	RunBatch(context.Background(), db, cfg, rt, targets)
	if started {
		t.Fatal("mihomo must not start without a plain template")
	}
	var ewma any
	if err := db.db.QueryRow("SELECT sp_ewma FROM nodes WHERE host='h1'").Scan(&ewma); err != nil {
		t.Fatal(err)
	}
	if ewma != nil {
		t.Fatalf("sp_ewma=%v, batch must not write", ewma)
	}
}

func TestOneShotMissingPublishExitsZero(t *testing.T) {
	dir := t.TempDir()
	cfg := Defaults()
	cfg.DBPath = filepath.Join(dir, "hub.sqlite")
	cfg.WorkDir = filepath.Join(dir, "work")
	cfg.Alive = filepath.Join(dir, "absent-alive.json")
	cfg.Publish = filepath.Join(dir, "absent-hub.json")
	cfg.GPCfg = filepath.Join(dir, "absent-gp.json")
	cfg.ProxycheckEnv = filepath.Join(dir, "absent-pc.env")
	cfg.ScamalyticsEnv = filepath.Join(dir, "absent-sa.env")
	cfg.SkipQuality = true
	cfg.OneShot = true
	cfg.MihomoStartup = 0
	db, err := Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplySchema(db.db, SchemaSQL); err != nil {
		t.Fatal(err)
	}
	db.Close()

	rt := testRuntime()
	rt.Runner = &runnerStub{}
	start := time.Now()
	code := RunWithRuntime(context.Background(), cfg, rt)
	if code != 0 {
		t.Fatalf("exit code=%d, want 0", code)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("one-shot waited %.1fs", time.Since(start).Seconds())
	}
}

func TestResetSPMode(t *testing.T) {
	dir := t.TempDir()
	cfg := Defaults()
	cfg.DBPath = filepath.Join(dir, "hub.sqlite")
	cfg.ResetSP = true
	cfg.MihomoStartup = 0
	db, err := Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplySchema(db.db, SchemaSQL); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, "INSERT INTO nodes(host,ip,alive,sp_ewma,sp_n) VALUES('h','1.1.1.1',1,9,2)")
	db.Close()

	rt := testRuntime()
	if code := RunWithRuntime(context.Background(), cfg, rt); code != 0 {
		t.Fatalf("exit=%d", code)
	}
	db, err = Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var ewma any
	var n int
	if err := db.db.QueryRow("SELECT sp_ewma, sp_n FROM nodes WHERE host='h'").Scan(&ewma, &n); err != nil {
		t.Fatal(err)
	}
	if ewma != nil || n != 0 {
		t.Fatalf("reset left ewma=%v n=%d", ewma, n)
	}
}

func TestSemanticsChangeClearsSpeedState(t *testing.T) {
	dir := t.TempDir()
	cfg := Defaults()
	cfg.DBPath = filepath.Join(dir, "hub.sqlite")
	cfg.Alive = filepath.Join(dir, "absent.json")
	cfg.Publish = filepath.Join(dir, "absent2.json")
	cfg.GPCfg = filepath.Join(dir, "absent-gp.json")
	cfg.ProxycheckEnv = cfg.DBPath + ".no-pc"
	cfg.ScamalyticsEnv = cfg.DBPath + ".no-sa"
	cfg.SkipQuality = true
	cfg.OneShot = true
	cfg.MihomoStartup = 0
	db, err := Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplySchema(db.db, SchemaSQL); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, "INSERT INTO nodes(host,ip,alive,sp_ewma,sp_ts) VALUES('h','1.1.1.1',0,9,'2026-01-01T00:00:00Z')")
	mustExec(t, db, "INSERT INTO meta(key,value) VALUES('sp_semantics','old')")
	db.Close()

	rt := testRuntime()
	rt.Runner = &runnerStub{}
	if code := RunWithRuntime(context.Background(), cfg, rt); code != 0 {
		t.Fatalf("exit=%d", code)
	}
	db, err = Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var ewma any
	_ = db.db.QueryRow("SELECT sp_ewma FROM nodes WHERE host='h'").Scan(&ewma)
	if ewma != nil {
		t.Fatalf("sp_ewma=%v after semantics change", ewma)
	}
	sem, _ := db.Semantics()
	if sem != SpeedSemantics {
		t.Fatalf("semantics=%q", sem)
	}
}

func TestInterruptibleSleepStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	base := func(time.Duration) bool {
		calls++
		cancel()
		return true
	}
	sleep := interruptibleSleep(ctx, base)
	if sleep(5 * time.Second) {
		t.Fatal("canceled sleep must return false")
	}
	if calls != 1 {
		t.Fatalf("base sleep called %d times, want 1", calls)
	}
}
