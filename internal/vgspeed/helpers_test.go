package vgspeed

import (
	"context"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestDB(t *testing.T) *DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hub.sqlite")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	if err := ApplySchema(db.db, SchemaSQL); err != nil {
		db.Close()
		t.Fatalf("schema: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func mustExec(t *testing.T, db *DB, query string, args ...any) {
	t.Helper()
	if _, err := db.db.Exec(query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

func insertNode(t *testing.T, db *DB, host, ip string, alive int, extra map[string]any) {
	t.Helper()
	cols := []string{"host", "ip", "alive"}
	vals := []any{host, ip, alive}
	for k, v := range extra {
		cols = append(cols, k)
		vals = append(vals, v)
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(cols)), ",")
	mustExec(t, db, "INSERT INTO nodes("+strings.Join(cols, ",")+") VALUES("+placeholders+")", vals...)
}

func fakeHTTP(fn func(*http.Request) (*http.Response, error)) *http.Client {
	return &http.Client{Transport: roundTripFunc(fn)}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

type procStub struct {
	alive   bool
	code    int
	tail    string
	stopped bool
}

func (p *procStub) Alive() bool        { return p.alive }
func (p *procStub) ExitCode() int      { return p.code }
func (p *procStub) Tail(int) string    { return p.tail }
func (p *procStub) Stop(time.Duration) { p.stopped = true; p.alive = false }

type runnerStub struct {
	runFn   func(ctx context.Context, bin string, args []string, timeout time.Duration) ([]byte, bool, error)
	startFn func(ctx context.Context, bin string, args []string, logPath, dir string) (Proc, error)
	started []string
}

func (r *runnerStub) Run(ctx context.Context, bin string, args []string, timeout time.Duration) ([]byte, bool, error) {
	if r.runFn == nil {
		return nil, false, nil
	}
	return r.runFn(ctx, bin, args, timeout)
}

func (r *runnerStub) Start(ctx context.Context, bin string, args []string, logPath, dir string) (Proc, error) {
	r.started = append([]string{bin}, args...)
	if r.startFn == nil {
		return &procStub{alive: true}, nil
	}
	return r.startFn(ctx, bin, args, logPath, dir)
}

func testRuntime() *Runtime {
	return &Runtime{
		Now:           func() time.Time { return time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC) },
		Sleep:         func(time.Duration) bool { return true },
		Logf:          func(string) {},
		HTTP:          &http.Client{},
		Runner:        &runnerStub{},
		LoadAvg:       func() float64 { return 0 },
		MihomoStartup: 0,
	}
}
