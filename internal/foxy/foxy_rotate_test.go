package foxy

import (
	"database/sql"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/anton1615/proxy-pool-collection-go/internal/foxyclient"
)

func seedAccount(t *testing.T, p *Pool, token, state, assigned string, quotaMax, quotaLeft int64) {
	t.Helper()
	err := p.db.Do(func(conn *sql.DB) error {
		_, err := conn.Exec(`INSERT INTO accounts(token,state,assigned_to,quota_max,quota_left)
			VALUES(?,?,?,?,?)`, token, state, assigned, quotaMax, quotaLeft)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func fakeBackend(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "foxyvpn")
	script := `#!/bin/sh
for a in "$@"; do case "$a" in 127.0.0.1:*) addr=$a;; esac; done
exec python3 -c 'import socket,sys,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("127.0.0.1",int(sys.argv[1]))); s.listen(8); time.sleep(600)' "${addr#*:}"
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func newRotatePool(t *testing.T) *Pool {
	t.Helper()
	dir := t.TempDir()
	opt := Options{PoolDir: dir, DB: filepath.Join(dir, "db.sqlite"),
		BindHost: "127.0.0.1", FoxyBin: fakeBackend(t), ReadyTimeout: 5 * time.Second}
	p, err := New(opt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func TestRotationSwapsDeadTokens(t *testing.T) {
	p := newRotatePool(t)
	old := []string{"d1", "d2", "d3"}
	for _, tok := range old {
		seedAccount(t, p, tok, "dead", "", 0, 0)
	}
	fresh := []string{"f1", "f2", "f3"}
	for _, tok := range fresh {
		seedAccount(t, p, tok, "free", "", 100, 90)
	}
	in := &Instance{UID: "u1", Tokens: old, PublicPort: 20001, InternalPort: 30001}
	p.mu.Lock()
	p.putStored(in)
	p.inst["u1"] = in
	p.mu.Unlock()

	p.rotationCheck()

	p.mu.Lock()
	got := append([]string(nil), p.inst["u1"].Tokens...)
	p.mu.Unlock()
	if len(got) != 3 || got[0] != "f1" || got[2] != "f3" {
		t.Fatalf("tokens=%v", got)
	}
	states := map[string]string{}
	for _, a := range p.accounts() {
		states[a.Token] = a.State
	}
	if states["f1"] != "assigned" || states["d1"] != "free" {
		t.Fatalf("states=%v", states)
	}
}

func TestHealReplacesOnlyDeadMembers(t *testing.T) {
	p := newRotatePool(t)
	live := []string{"a1", "a2"}
	for _, tok := range live {
		seedAccount(t, p, tok, "assigned", "u1", 100, 90)
	}
	dead := []string{"x1", "x2"}
	for _, tok := range dead {
		seedAccount(t, p, tok, "dead", "", 0, 0)
	}
	for _, tok := range []string{"n1", "n2"} {
		seedAccount(t, p, tok, "free", "", 100, 90)
	}
	in := &Instance{UID: "u1", Tokens: append(append([]string{}, live...), dead...),
		PublicPort: 20001, InternalPort: 30001}
	p.mu.Lock()
	p.putStored(in)
	p.inst["u1"] = in
	p.mu.Unlock()

	p.healCheck()

	p.mu.Lock()
	got := append([]string(nil), p.inst["u1"].Tokens...)
	p.mu.Unlock()
	if len(got) != 4 || got[0] != "a1" || got[1] != "a2" {
		t.Fatalf("tokens=%v", got)
	}
	if got[2] != "n1" || got[3] != "n2" {
		t.Fatalf("fresh tokens=%v", got)
	}
}

func TestProbeAllQuarantinesDead(t *testing.T) {
	p := newRotatePool(t)
	seedAccount(t, p, "gone", "free", "", 0, 0)
	seedAccount(t, p, "live", "free", "", 0, 0)
	p.opt.Probe = func(token string) (ProbeResult, error) {
		if token == "gone" {
			return ProbeResult{Dead: true}, nil
		}
		return ProbeResult{Quota: foxyclient.Quota{Max: 100, Left: 42, Reset: "2027-01-01"}}, nil
	}
	p.probeAll()
	states := map[string]Account{}
	for _, a := range p.accounts() {
		states[a.Token] = a
	}
	if states["gone"].State != "quarantined" {
		t.Fatalf("gone state=%s", states["gone"].State)
	}
	if states["live"].QuotaLeft != 42 || states["live"].QuotaReset != "2027-01-01" {
		t.Fatalf("live=%+v", states["live"])
	}
}

func TestNetworkProbeTwoStrike(t *testing.T) {
	p := newRotatePool(t)
	calls := 0
	p.client = foxyclient.New()
	p.client.FXABase = "https://invalid.example"
	p.client.HTTP.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		body := `{"errno":110,"message":"revoked"}`
		return &http.Response{StatusCode: 401,
			Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	})
	p.client.Now = func() time.Time { return time.Unix(1, 0) }
	p.client.Nonce = func() []byte { return make([]byte, 6) }
	token := "00112233445566778899aabbccddeeff"
	res, err := p.networkProbe(token)
	if err != nil || !res.Dead {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if calls != 2 {
		t.Fatalf("oauth calls=%d, want 2 fresh exchanges", calls)
	}
}
