package foxy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/anton1615/proxy-pool-collection-go/internal/foxyclient"
	"github.com/anton1615/proxy-pool-collection-go/internal/store"
)

func newTestPool(t *testing.T) *Pool {
	t.Helper()
	dir := t.TempDir()
	opt := Options{PoolDir: dir, DB: filepath.Join(dir, "db.sqlite"),
		APIHost: "127.0.0.1", BindHost: "127.0.0.1", FoxyBin: "/bin/true", ReadyTimeout: 300 * time.Millisecond}
	p, err := New(opt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func TestStatusCountsAccounts(t *testing.T) {
	p := newTestPool(t)
	ins := []Account{
		{Token: "t1", State: "free", QuotaLeft: 10},
		{Token: "t2", State: "assigned"},
		{Token: "t3", State: "dead"},
		{Token: "t4", State: "quarantined"},
	}
	for _, a := range ins {
		_ = p.db.Do(func(conn *sql.DB) error {
			_, err := conn.Exec("INSERT INTO accounts(token,state,quota_left) VALUES(?,?,?)",
				a.Token, a.State, a.QuotaLeft)
			return err
		})
	}
	rec := httptest.NewRecorder()
	p.route(rec, httptest.NewRequest("GET", "/status", nil))
	if rec.Code != 200 {
		t.Fatalf("code=%d", rec.Code)
	}
	var body struct {
		Instances []any `json:"instances"`
		Accounts  struct {
			Total, Free, Assigned, Dead, Quarantined int
		} `json:"accounts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Accounts.Total != 4 || body.Accounts.Free != 1 ||
		body.Accounts.Dead != 1 || body.Accounts.Quarantined != 1 {
		t.Fatalf("accounts=%+v", body.Accounts)
	}
	if body.Instances == nil {
		t.Fatal("instances must be a list")
	}
}

func TestSubYAMLShape(t *testing.T) {
	p := newTestPool(t)
	p.inst["u1"] = &Instance{UID: "u1", PublicPort: 20001}
	got := p.subscription("u1")
	for _, want := range []string{"proxies:\n", "type: socks5", "port: 20001",
		"foxyvpn-u1", "rules:\n  - MATCH,foxyvpn\n"} {
		if !contains(got, want) {
			t.Fatalf("subscription missing %q:\n%s", want, got)
		}
	}
	if p.subscription("nope") != "proxies:\nproxy-groups:\n  - name: foxyvpn\n    type: select\n    proxies:\nrules:\n  - MATCH,foxyvpn\n" {
		t.Fatalf("unknown uid must render empty: %q", p.subscription("nope"))
	}
}

func TestRegisterPersistsAndReuses(t *testing.T) {
	p := newTestPool(t)
	p.mu.Lock()
	in := &Instance{UID: "u1", CreatedAt: 1, PublicPort: p.nextPortLocked("public_port", 20000),
		InternalPort: p.nextPortLocked("internal_port", 30000)}
	if err := p.putStored(in); err != nil {
		t.Fatal(err)
	}
	p.mu.Unlock()
	if got := p.storedInstance("u1"); got == nil || got.PublicPort != in.PublicPort {
		t.Fatalf("stored=%+v", got)
	}
	p.inst = map[string]*Instance{}
	path := filepath.Join(p.opt.PoolDir, "u1.txt")
	os.Remove(path)
	if _, err := p.register("u1", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("pool file not written: %v", err)
	}
}

// holdPublicBase makes the pool's public base a port another process owns and
// seeds the accounts a register needs.
func holdPublicBase(t *testing.T, p *Pool) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	p.opt.PublicBase = ln.Addr().(*net.TCPAddr).Port
	for _, a := range []Account{{Token: "t1", QuotaLeft: 10}, {Token: "t2", QuotaLeft: 10},
		{Token: "t3", QuotaLeft: 10}, {Token: "t4", QuotaLeft: 10}, {Token: "t5", QuotaLeft: 10}} {
		_ = p.db.Do(func(conn *sql.DB) error {
			_, err := conn.Exec("INSERT INTO accounts(token,state,quota_left) VALUES(?,?,?)",
				a.Token, "free", a.QuotaLeft)
			return err
		})
	}
	return p.opt.PublicBase
}

// A front that cannot bind must fail the register: another process owns the
// port, and handing it out would send the client's traffic there (seen on the
// live host, where WARP mihomo held the port).
func TestRegisterFailsWhenFrontPortTaken(t *testing.T) {
	p := newTestPool(t)
	held := holdPublicBase(t, p)
	p.ports.MaxSkips = 1 // one candidate, so the allocator cannot step around the holder
	rec := httptest.NewRecorder()
	p.route(rec, httptest.NewRequest("GET", "/register?uid=u9", nil))
	want := fmt.Sprintf("public port %d unavailable", held)
	if rec.Code != 500 || !contains(rec.Body.String(), want) {
		t.Fatalf("code=%d body=%q", rec.Code, rec.Body.String())
	}
	if p.storedInstance("u9") != nil || len(p.inst) != 0 {
		t.Fatalf("failed register left an instance: stored=%+v live=%d", p.storedInstance("u9"), len(p.inst))
	}
	free := 0
	for _, a := range p.accounts() {
		if a.State == "free" {
			free++
		}
	}
	if free != 5 {
		t.Fatalf("free accounts after failed register = %d, want 5", free)
	}
}

// With room to step aside the register takes the next free port, so the
// client's traffic never lands on the process that holds the counter's port.
func TestRegisterSkipsTakenFrontPort(t *testing.T) {
	p := newTestPool(t)
	held := holdPublicBase(t, p)
	rec := httptest.NewRecorder()
	p.route(rec, httptest.NewRequest("GET", "/register?uid=u9", nil))
	in := p.storedInstance("u9")
	if rec.Code != 200 || in == nil || in.PublicPort == held {
		t.Fatalf("code=%d stored=%+v held=%d", rec.Code, in, held)
	}
}

// The stored path (an instance that outlived a restart) must not hand out
// its port either, but keeps the instance: the next register retries the
// bind once the port is free.
func TestRegisterStoredFailsWhileFrontPortTaken(t *testing.T) {
	p := newTestPool(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	p.mu.Lock()
	stored := &Instance{UID: "u1", CreatedAt: 1, PublicPort: port,
		InternalPort: p.nextPortLocked("internal_port", 30000)}
	err = p.putStored(stored)
	p.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("public port %d unavailable", port)
	if _, err := p.register("u1", "", ""); err == nil || !contains(err.Error(), want) {
		t.Fatalf("register with the port taken: err=%v", err)
	}
	if p.storedInstance("u1") == nil {
		t.Fatal("stored instance deleted by a failed bind")
	}
	ln.Close()
	if in, err := p.register("u1", "", ""); err != nil || in.PublicPort != port {
		t.Fatalf("register after the port freed: in=%+v err=%v", in, err)
	}
}

func TestTokenGuardRedirect(t *testing.T) {
	p := newTestPool(t)
	p.opt.UIToken = "secret"
	rec := httptest.NewRecorder()
	p.route(rec, httptest.NewRequest("GET", "/secret", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/secret/" {
		t.Fatalf("code=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	rec = httptest.NewRecorder()
	p.route(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 404 {
		t.Fatalf("root must be hidden, code=%d", rec.Code)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

var _ = store.FoxySchema

func TestSpawnReapsExitedBackend(t *testing.T) {
	p := newTestPool(t)
	p.opt.FoxyBin = "/bin/true"
	in := &Instance{UID: "reap", Tokens: []string{"tok"}, PublicPort: 20001, InternalPort: 30001}
	p.mu.Lock()
	ok := p.spawnLocked(in, in.Tokens, "test")
	backend := in.backend
	p.mu.Unlock()
	if ok {
		t.Fatal("a backend that exits cannot be ready")
	}
	select {
	case <-backend.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("Done never closed: child was not reaped")
	}
}

// sleepBackend is a stand-in foxyvpn that ignores its flags and never listens.
func sleepBackend(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "foxyvpn")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexec sleep 60\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

// listenBackend is a stand-in foxyvpn: a SOCKS5 echo server on --listen.
func listenBackend(t *testing.T) string {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	bin := filepath.Join(t.TempDir(), "foxyvpn")
	script := "#!/bin/sh\nwhile [ $# -gt 0 ]; do case $1 in --listen) L=$2; shift;; esac; shift; done\nexec " + py + ` -c '
import socket, sys, threading, time
def serve(c):
    try:
        def need(n):
            d = b""
            while len(d) < n:
                x = c.recv(n - len(d))
                if not x:
                    raise EOFError
                d += x
            return d
        need(2); need(need(1)[0]); c.sendall(b"\x05\x00")
        h = need(4)
        need({1: 4, 4: 16}.get(h[3]) or need(1)[0]); need(2)
        c.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        while True:
            d = c.recv(4096)
            if not d:
                break
            c.sendall(d)
    except Exception:
        pass
    c.close()
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
host, port = sys.argv[1].rsplit(":", 1); s.bind((host, int(port))); s.listen(16)
def accept_loop():
    while True:
        c, _ = s.accept()
        threading.Thread(target=serve, args=(c,), daemon=True).start()
threading.Thread(target=accept_loop, daemon=True).start()
time.sleep(60)
' "$L"
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

// A replacement that does not come up must leave the client on the old
// backend, as Python does; the port once moved on and stranded it.
func TestRotateKeepsOldBackendWhenReplacementNotReady(t *testing.T) {
	p := newTestPool(t)
	p.opt.FoxyBin = sleepBackend(t)
	in, err := p.register("u", "", "")
	if err != nil {
		t.Fatal(err)
	}
	old, oldPort := in.backend, in.InternalPort
	got, ok := p.rotate("u", "JP", "")
	if ok || got.backend != old || got.InternalPort != oldPort {
		t.Fatalf("ok=%v old-kept=%v port=%d want %d", ok, got.backend == old, got.InternalPort, oldPort)
	}
	select {
	case <-old.Done():
		t.Fatal("old backend was stopped")
	default:
	}
}

// A replaced backend with no tunnel on it is stopped at once, not after the
// five-minute drain (Python retire_backend).
func TestRotateRetiresIdleBackendAtOnce(t *testing.T) {
	p := newTestPool(t)
	p.opt.FoxyBin = listenBackend(t)
	in, err := p.register("u", "", "")
	if err != nil {
		t.Fatal(err)
	}
	old := in.backend
	if _, ok := p.rotate("u", "JP", ""); !ok {
		t.Fatal("rotate failed")
	}
	select {
	case <-old.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("idle replaced backend still running")
	}
}

// Close must also stop a replaced backend that is still draining.
func TestCloseStopsDrainingBackend(t *testing.T) {
	p := newTestPool(t)
	p.opt.FoxyBin = listenBackend(t)
	in, err := p.register("u", "", "")
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", net.JoinHostPort(p.opt.BindHost, strconv.Itoa(in.PublicPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte{5, 1, 0})
	io.ReadFull(c, make([]byte, 2))
	c.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80})
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil || !bytes.Equal(reply, []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}) {
		t.Fatalf("socks reply=%v err=%v, want the tunnel", reply, err)
	}
	old := in.backend
	if _, ok := p.rotate("u", "JP", ""); !ok {
		t.Fatal("rotate failed")
	}
	p.Close()
	select {
	case <-old.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Close left the draining backend running")
	}
}

func TestRefreshAccountsIngestsNewTokens(t *testing.T) {
	p := newTestPool(t)
	p.opt.Pool = filepath.Join(p.opt.PoolDir, "pool.txt")
	p.opt.AuthDir = filepath.Join(p.opt.PoolDir, "auth")
	if err := os.MkdirAll(p.opt.AuthDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"a.json": `{"session_token":"t-new","email":"a@x","uid":"u1","quota":{"x-quota-limit":"5000000000","x-quota-remaining":4500000000,"x-quota-reset":"2026-12-10T00:00:00Z"}}`,
		"b.json": `{"email":"no token"}`,
		"c.json": `not json`,
		"d.txt":  `{"session_token":"t-txt"}`,
	} {
		if err := os.WriteFile(filepath.Join(p.opt.AuthDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(p.opt.Pool, []byte("t-new\n\n# comment\nt-known\nt-nometa\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = p.db.Do(func(conn *sql.DB) error {
		_, err := conn.Exec("INSERT INTO accounts(token,state) VALUES('t-known','assigned')")
		return err
	})
	if n := p.refreshAccounts(); n != 2 {
		t.Fatalf("first refresh added %d, want 2", n)
	}
	if n := p.refreshAccounts(); n != 0 {
		t.Fatalf("second refresh added %d, want 0", n)
	}
	byToken := map[string]Account{}
	for _, a := range p.accounts() {
		byToken[a.Token] = a
	}
	got := byToken["t-new"]
	if got.Email != "a@x" || got.UID != "u1" || got.QuotaMax != 5000000000 ||
		got.QuotaLeft != 4500000000 || got.QuotaReset != "2026-12-10T00:00:00Z" || got.State != "free" {
		t.Fatalf("ingested account = %+v", got)
	}
	if byToken["t-nometa"].State != "free" || byToken["t-nometa"].QuotaMax != 0 {
		t.Fatalf("account without metadata = %+v", byToken["t-nometa"])
	}
	if byToken["t-known"].State != "assigned" {
		t.Fatalf("known account rewritten: %+v", byToken["t-known"])
	}
	if _, ok := byToken["t-txt"]; ok {
		t.Fatal("a non-JSON file was ingested")
	}
}

func TestListServersServesCachedCountryList(t *testing.T) {
	p := newTestPool(t)
	calls := 0
	p.opt.FetchServers = func(context.Context) (map[string]foxyclient.ServerListEntry, error) {
		calls++
		return map[string]foxyclient.ServerListEntry{
			"NL": {Name: "Netherlands", Servers: []foxyclient.ServerListServer{
				{Host: "nl-1.example", Port: 443, City: "AMS", Quarantined: true}}},
			"JP": {Name: "Japan", Servers: []foxyclient.ServerListServer{}},
		}, nil
	}
	type country struct {
		Name    string
		Servers []map[string]any
	}
	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		p.route(rec, httptest.NewRequest("GET", "/list-servers", nil))
		got := map[string]country{}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != 200 {
			t.Fatalf("code=%d err=%v body=%s", rec.Code, err, rec.Body.String())
		}
		nl := got["NL"]
		if nl.Name != "Netherlands" || len(nl.Servers) != 1 {
			t.Fatalf("NL = %+v", nl)
		}
		if s := nl.Servers[0]; s["host"] != "nl-1.example" || s["port"] != float64(443) ||
			s["city"] != "AMS" || s["quarantined"] != true {
			t.Fatalf("NL server = %v", s)
		}
		if got["JP"].Servers == nil {
			t.Fatalf("a country without servers must list []: %s", rec.Body.String())
		}
	}
	if calls != 1 {
		t.Fatalf("fetched %d times, want 1 (cached)", calls)
	}
	rec := httptest.NewRecorder()
	p.route(rec, httptest.NewRequest("GET", "/ui-state", nil))
	var state struct {
		Countries map[string]string `json:"countries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &state); err != nil || state.Countries["NL"] != "Netherlands" {
		t.Fatalf("ui-state countries = %v err=%v", state.Countries, err)
	}
}

func TestListServersFailsWithoutCache(t *testing.T) {
	p := newTestPool(t)
	p.opt.FetchServers = func(context.Context) (map[string]foxyclient.ServerListEntry, error) {
		return nil, errors.New("server list: boom")
	}
	rec := httptest.NewRecorder()
	p.route(rec, httptest.NewRequest("GET", "/list-servers", nil))
	if rec.Code != 500 || !contains(rec.Body.String(), "server list: boom") {
		t.Fatalf("code=%d body=%q", rec.Code, rec.Body.String())
	}
}
