package urn

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func readFakeLog(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("fake log: %v", err)
	}
	defer f.Close()
	var out []map[string]any
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var rec map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil {
			t.Fatalf("fake log line %q: %v", scanner.Text(), err)
		}
		out = append(out, rec)
	}
	return out
}

func argvOf(rec map[string]any) []string {
	raw, _ := rec["argv"].([]any)
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func containsSeq(argv []string, seq ...string) bool {
	for i := 0; i+len(seq) <= len(argv); i++ {
		ok := true
		for j := range seq {
			if argv[i+j] != seq[j] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func TestSpawnBackendArgsAndEnv(t *testing.T) {
	stub, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	logPath := filepath.Join(t.TempDir(), "fake.log")
	opts.ExtraEnv = []string{"FAKE_URN_LOG=" + logPath}
	m := newTestManager(t, opts)
	port := freePort(t)

	inst := &Instance{UID: "u1", Proxy: "prov-1"}
	b, err := m.spawnBackend(inst, []string{"seed-a"}, port)
	if err != nil {
		t.Fatal(err)
	}
	defer b.stop(2 * time.Second)
	if !m.waitReady(port, 3*time.Second, b) {
		t.Fatal("fake adapter did not become ready")
	}
	if !b.alive() {
		t.Fatal("backend reported dead while listening")
	}
	records := readFakeLog(t, logPath)
	if len(records) != 1 {
		t.Fatalf("fake log records = %d", len(records))
	}
	rec := records[0]
	argv := argvOf(rec)
	if !containsSeq(argv, "--addr", "127.0.0.1:"+strconv.Itoa(port)) {
		t.Fatalf("argv missing addr: %v", argv)
	}
	if !containsSeq(argv, "--provider-id", "prov-1") {
		t.Fatalf("argv missing provider: %v", argv)
	}
	if containsSeq(argv, "--country", "United States") {
		t.Fatalf("pinned provider must not also pass country: %v", argv)
	}
	if rec["user_auth"] != "seed-a" {
		t.Fatalf("USER_AUTH = %v", rec["user_auth"])
	}
	if rec["by_jwt"] != "jwt-seed-a" {
		t.Fatalf("BY_JWT = %v", rec["by_jwt"])
	}
	if rec["password"] != "urn-pool" {
		t.Fatalf("PASSWORD = %v", rec["password"])
	}
	stub.mu.Lock()
	logins := stub.loginCalls
	stub.mu.Unlock()
	if logins == 0 {
		t.Fatal("spawn did not fetch a cached login token")
	}
	b.stop(2 * time.Second)
	if b.alive() {
		t.Fatal("backend still alive after stop")
	}
}

func TestSpawnBackendCountryAndDeadAdapter(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	logPath := filepath.Join(t.TempDir(), "fake.log")
	opts.ExtraEnv = []string{"FAKE_URN_LOG=" + logPath}
	m := newTestManager(t, opts)

	port := freePort(t)
	b, err := m.spawnBackend(&Instance{UID: "u2", Country: "JP"}, []string{"seed-a"}, port)
	if err != nil {
		t.Fatal(err)
	}
	defer b.stop(2 * time.Second)
	if !m.waitReady(port, 3*time.Second, b) {
		t.Fatal("country adapter did not become ready")
	}
	records := readFakeLog(t, logPath)
	if !containsSeq(argvOf(records[0]), "--country", "JP") {
		t.Fatalf("argv: %v", argvOf(records[0]))
	}

	deadPort := freePort(t)
	dead, err := m.spawnBackend(&Instance{UID: "u3", Proxy: "dead-prov"}, []string{"seed-a"}, deadPort)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if m.waitReady(deadPort, 5*time.Second, dead) {
		t.Fatal("dead adapter reported ready")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("waitReady waited out the timeout instead of noticing exit: %v", elapsed)
	}
	dead.stop(time.Second)
}

func TestKillOurBackendsScopedByMarker(t *testing.T) {
	opts := testOptions(t)
	m := newTestManager(t, opts)
	own := exec.Command(fakeProxy, "--addr", "127.0.0.1:0")
	own.Env = append(os.Environ(), "PPC_URN_OWNER="+m.marker)
	if err := own.Start(); err != nil {
		t.Fatal(err)
	}
	ownDone := make(chan struct{})
	go func() { _ = own.Wait(); close(ownDone) }()

	foreign := exec.Command(fakeProxy, "--addr", "127.0.0.1:0")
	foreign.Env = append(os.Environ(), "PPC_URN_OWNER=/some/other/pool.sqlite")
	if err := foreign.Start(); err != nil {
		t.Fatal(err)
	}
	foreignDone := make(chan struct{})
	go func() { _ = foreign.Wait(); close(foreignDone) }()
	t.Cleanup(func() {
		if foreign.Process != nil {
			_ = foreign.Process.Kill()
		}
		<-foreignDone
	})
	time.Sleep(100 * time.Millisecond)

	if killed := m.killOurBackends(); killed != 1 {
		t.Fatalf("killed = %d, want 1", killed)
	}
	select {
	case <-ownDone:
	case <-time.After(3 * time.Second):
		t.Fatal("own adapter survived the sweep")
	}
	select {
	case <-foreignDone:
		t.Fatal("foreign adapter was killed")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestSweepOrphansKeepsLivePorts(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	m := newTestManager(t, opts)

	livePort := freePort(t)
	liveBackend, err := m.spawnBackend(&Instance{UID: "live", Country: "JP"}, []string{"seed-a"}, livePort)
	if err != nil {
		t.Fatal(err)
	}
	defer liveBackend.stop(2 * time.Second)
	if !m.waitReady(livePort, 3*time.Second, liveBackend) {
		t.Fatal("live adapter not ready")
	}
	m.addInstance(&Instance{UID: "live", PublicPort: freePort(t), InternalPort: livePort})

	orphanPort := freePort(t)
	orphan, err := m.spawnBackend(&Instance{UID: "orphan", Country: "JP"}, []string{"seed-b"}, orphanPort)
	if err != nil {
		t.Fatal(err)
	}
	if !m.waitReady(orphanPort, 3*time.Second, orphan) {
		t.Fatal("orphan adapter not ready")
	}

	killed := m.sweepOrphans()
	if killed != 1 {
		t.Fatalf("swept %d, want 1", killed)
	}
	waitFor(t, 3*time.Second, "orphan exit", func() bool { return !orphan.alive() })
	if !liveBackend.alive() {
		t.Fatal("sweep killed a live instance's adapter")
	}
}

func TestBackendStopEscalates(t *testing.T) {
	opts := testOptions(t)
	script := filepath.Join(t.TempDir(), "urnproxy")
	content := "#!/bin/sh\ntrap '' TERM\nwhile true; do sleep 0.05; done\n"
	if err := os.WriteFile(script, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	opts.UrnProxy = script
	opts.APIURL = "http://127.0.0.1:1"
	m := newTestManager(t, opts)
	port := freePort(t)
	b, err := m.spawnBackend(&Instance{UID: "stubborn", Country: "JP"}, []string{"seed-a"}, port)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	b.stop(200 * time.Millisecond)
	if b.alive() {
		t.Fatal("backend still alive after SIGKILL escalation")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("stop took %v", elapsed)
	}
}
