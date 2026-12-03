package urn

import (
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeProxy is a compiled stand-in named "urnproxy": the sweep code matches
// processes by argv[0], so a script would not exercise it.
var fakeProxy string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "urn-fake-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "tempdir:", err)
		os.Exit(1)
	}
	out := filepath.Join(dir, "urnproxy")
	cmd := exec.Command("go", "build", "-o", out, "./testdata/fake_urnproxy.go")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "build fake urnproxy:", err)
		os.Exit(1)
	}
	fakeProxy = out
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func testSeeds() []string { return []string{"seed-a", "seed-b", "seed-c", "seed-d"} }

// testOptions builds a hermetic instance: every state path is under a temp
// dir, the adapter is the fake, and port bases come from free ports.
func testOptions(t *testing.T) Options {
	t.Helper()
	dir := t.TempDir()
	opts := DefaultOptions()
	opts.Dir = dir
	opts.Pool = filepath.Join(dir, "pool.txt")
	opts.AuthDir = filepath.Join(dir, "auth")
	opts.DB = filepath.Join(dir, "db.sqlite")
	opts.LogDir = filepath.Join(dir, "logs")
	opts.BindHost = "127.0.0.1"
	opts.UrnProxy = fakeProxy
	base := freePort(t)
	opts.PublicPortBase = base
	// Keep the two ranges apart: the ephemeral allocator never hands out a
	// port above 60999, so base+1000 is in range and collision-free.
	opts.InternalPortBase = base + 1000
	opts.Rand = rand.New(rand.NewPCG(0x5eed, 0x1234))
	opts.Logf = func(format string, args ...any) { t.Logf(format, args...) }
	if err := os.MkdirAll(opts.AuthDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var pool strings.Builder
	seeds := testSeeds()
	for _, seed := range seeds {
		pool.WriteString(seed + "\n")
	}
	if err := os.WriteFile(opts.Pool, []byte(pool.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	for i, seed := range seeds {
		rec := map[string]string{
			"seedphrase":   seed,
			"network_id":   fmt.Sprintf("net-%d", i),
			"network_name": fmt.Sprintf("account-%d", i),
		}
		raw, _ := json.Marshal(rec)
		if err := os.WriteFile(filepath.Join(opts.AuthDir, seed+".json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := opts.Resolve(); err != nil {
		t.Fatal(err)
	}
	return opts
}

func newTestManager(t *testing.T, opts Options) *manager {
	t.Helper()
	st, err := openStore(opts.DB)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	m := newManager(opts, st)
	t.Cleanup(func() {
		m.shutdown()
		_ = st.Close()
	})
	if _, err := m.refreshAccounts(); err != nil {
		t.Fatalf("refresh accounts: %v", err)
	}
	return m
}

func startAPI(t *testing.T, m *manager) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(m.httpHandler())
	t.Cleanup(srv.Close)
	return srv
}

// stubAPI implements the four api.bringyour.com endpoints the wrapper calls.
type stubAPI struct {
	mu             sync.Mutex
	loginCalls     int
	locationCalls  int
	providerCalls  int
	locations      []map[string]any
	providers      []map[string]any
	locationStatus int
	providerStatus int
	balanceMax     int64
	balanceLeft    int64
}

func newStubAPI(t *testing.T) (*stubAPI, *httptest.Server) {
	t.Helper()
	stub := &stubAPI{
		locations: []map[string]any{},
		providers: []map[string]any{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Seedphrase string `json:"seedphrase"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		stub.mu.Lock()
		stub.loginCalls++
		stub.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"network": map[string]string{"by_jwt": "jwt-" + body.Seedphrase},
		})
	})
	mux.HandleFunc("/subscription/balance", func(w http.ResponseWriter, r *http.Request) {
		stub.mu.Lock()
		max, left := stub.balanceMax, stub.balanceLeft
		stub.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"start_balance_byte_count": max,
			"balance_byte_count":       left,
			"active_transfer_balances": []map[string]string{{"end_time": "2026-12-03T00:00:00Z"}},
		})
	})
	mux.HandleFunc("/network/provider-locations", func(w http.ResponseWriter, r *http.Request) {
		stub.mu.Lock()
		stub.locationCalls++
		status := stub.locationStatus
		locations := stub.locations
		stub.mu.Unlock()
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"locations": locations})
	})
	mux.HandleFunc("/network/find-providers2", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Exclude []string `json:"exclude_client_ids"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		stub.mu.Lock()
		stub.providerCalls++
		status := stub.providerStatus
		providers := stub.providers
		stub.mu.Unlock()
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		// The real API never re-sends excluded ids; a paging client stops on
		// an empty page.
		if len(body.Exclude) > 0 {
			providers = nil
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"providers": providers})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return stub, srv
}

func httpGet(t *testing.T, url string) (int, string, http.Header) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s: %v", url, err)
	}
	return resp.StatusCode, string(body), resp.Header
}

func decodeJSON[T any](t *testing.T, body string) T {
	t.Helper()
	var out T
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode %q: %v", body, err)
	}
	return out
}

func writeHubOpen(t *testing.T, opts Options, updatedAt float64, providers []map[string]any) {
	t.Helper()
	doc := map[string]any{"updated_at": updatedAt, "providers": providers}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(opts.HubOpen, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}
