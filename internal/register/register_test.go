package register

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubCtrl struct {
	mu    sync.Mutex
	pins  []string
	alive []string
	paths []string
}

func (s *stubCtrl) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/providers/proxies/hub", func(w http.ResponseWriter, r *http.Request) {
		proxies := make([]map[string]any, 0, len(s.alive))
		for _, n := range s.alive {
			proxies = append(proxies, map[string]any{"name": n, "alive": true})
		}
		json.NewEncoder(w).Encode(map[string]any{"proxies": proxies})
	})
	mux.HandleFunc("/proxies/", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		s.mu.Lock()
		s.pins = append(s.pins, r.URL.Path+"="+body["name"].(string))
		s.mu.Unlock()
		w.Write([]byte("{}"))
	})
	mux.HandleFunc("/connections", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"connections":[]}`)
	})
	return mux
}

func newTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	ctrl := &stubCtrl{alive: []string{"VG-JP-1.2.3.4", "VG-US-1.2.3.5"}}
	srv := httptest.NewServer(ctrl.handler())
	t.Cleanup(srv.Close)
	state := filepath.Join(t.TempDir(), "register.json")
	s := New(Options{State: state, API: srv.URL, Ports: []int{7911, 7912}, Bind: "127.0.0.1"})
	s.SetLogSink(func(string) {})
	s.logSink = func(string) {}
	return s, state
}

func call(s *Server, path string) (int, map[string]any) {
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	var body map[string]any
	json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body
}

func TestRegisterRotateDelete(t *testing.T) {
	s, state := newTestServer(t)
	code, body := call(s, "/register?uid=a")
	if code != 200 || body["port"].(float64) < 7911 {
		t.Fatalf("register code=%d body=%v", code, body)
	}
	if !strings.HasSuffix(body["proxy"].(string), ":7911") && !strings.HasSuffix(body["proxy"].(string), ":7912") {
		t.Fatalf("proxy=%v", body["proxy"])
	}
	data, err := os.ReadFile(state)
	if err != nil || !strings.Contains(string(data), "\n \"a\": {") {
		t.Fatalf("state not indent=1 sorted: %q err=%v", data, err)
	}
	code, body = call(s, "/register?uid=a")
	if code != 200 || body["note"] != "already registered" {
		t.Fatalf("repeat code=%d body=%v", code, body)
	}
	code, body = call(s, "/rotate?uid=a")
	if code != 200 || body["killed_idle_conns"].(float64) != 0 {
		t.Fatalf("rotate code=%d body=%v", code, body)
	}
	code, body = call(s, "/delete?uid=nope")
	if code != 200 || body["deleted"] != false {
		t.Fatalf("delete unknown code=%d body=%v", code, body)
	}
	code, _ = call(s, "/delete?uid=a")
	if code != 200 {
		t.Fatalf("delete code=%d", code)
	}
	code, body = call(s, "/nodes")
	if code != 200 || body["count"].(float64) != 2 {
		t.Fatalf("nodes code=%d body=%v", code, body)
	}
	code, body = call(s, "/status")
	if code != 200 || body["count"].(float64) != 0 {
		t.Fatalf("status code=%d body=%v", code, body)
	}
}

// The live API keeps cooldowns in cooldown.json next to the state file and
// names the advertised host in every proxy URL: consumers on other hosts dial
// that address, not the controller's.
func TestCooldownFileAndAdvertisedHost(t *testing.T) {
	s, state := newTestServer(t)
	want := filepath.Join(filepath.Dir(state), "cooldown.json")
	if s.opt.Cooldown != want {
		t.Fatalf("cooldown file = %q, want %q", s.opt.Cooldown, want)
	}
	ctrl := &stubCtrl{alive: []string{"VG-JP-1.2.3.4"}}
	srv := httptest.NewServer(ctrl.handler())
	defer srv.Close()
	s2 := New(Options{State: filepath.Join(t.TempDir(), "register.json"), API: srv.URL,
		APIHost: "192.0.2.10", Ports: []int{7911}, Bind: "127.0.0.1"})
	_, body := call(s2, "/register?uid=a")
	if body["proxy"] != "http://192.0.2.10:7911" {
		t.Fatalf("proxy = %v", body["proxy"])
	}
}

func TestUIDRequiredAndExhaustion(t *testing.T) {
	s, _ := newTestServer(t)
	if code, _ := call(s, "/register"); code != 400 {
		t.Fatalf("uid required code=%d", code)
	}
	call(s, "/register?uid=a")
	call(s, "/register?uid=b")
	code, body := call(s, "/register?uid=c")
	if code != 503 || body["error"] != "all ports taken" {
		t.Fatalf("exhaustion code=%d body=%v", code, body)
	}
}

func TestCooldownExcludesExitIP(t *testing.T) {
	s, _ := newTestServer(t)
	code, body := call(s, "/register?uid=a")
	if code != 200 {
		t.Fatalf("register code=%d body=%v", code, body)
	}
	first := body["node"].(string)
	code, body = call(s, "/cooldown?uid=a&mode=short")
	if code != 200 || body["target"] != first {
		t.Fatalf("cooldown code=%d body=%v", code, body)
	}
	if body["cidr"] != nil {
		t.Fatalf("cidr without param must be null: %v", body["cidr"])
	}
	_, body = call(s, "/rotate?uid=a")
	if body["node"] == first {
		t.Fatalf("rotate picked cooled node %v", body["node"])
	}
	_, body = call(s, "/rotate?uid=a")
	if body["node"] == first {
		t.Fatalf("cooled node came back: %v", body["node"])
	}
	if body["warning"] != "unchanged" {
		t.Fatalf("same-node rotate must warn unchanged: %v", body["warning"])
	}
}

func TestCooldownIgnoredWhenAllCooled(t *testing.T) {
	s, _ := newTestServer(t)
	call(s, "/register?uid=a")
	for _, target := range []string{"VG-JP-1.2.3.4", "VG-US-1.2.3.5"} {
		call(s, "/cooldown?uid=a&mode=short&target="+target)
	}
	_, body := call(s, "/rotate?uid=a")
	if !strings.Contains(body["warning"].(string), "cooldown_ignored") {
		t.Fatalf("warning=%v", body["warning"])
	}
}

func TestCooldownValidation(t *testing.T) {
	s, _ := newTestServer(t)
	call(s, "/register?uid=a")
	for path, want := range map[string]string{
		"/cooldown?uid=a&mode=week":          "mode must be short or long",
		"/cooldown?uid=a&mode=short&cidr=33": "cidr must be 1..32",
		"/cooldown?uid=a&mode=short&cidr=x":  "cidr must be 1..32",
		"/cooldown?uid=zz&mode=short":        "not registered",
		"/register?uid=b&scope=nope":         "scope must be global",
	} {
		code, body := call(s, path)
		if code != 400 && code != 404 || body["error"] != want {
			t.Fatalf("%s code=%d body=%v want %q", path, code, body, want)
		}
	}
}

func TestCooldownLegacyAndCIDR(t *testing.T) {
	s, state := newTestServer(t)
	call(s, "/register?uid=a")
	cdPath := s.opt.Cooldown
	until := float64(1 << 40)
	os.WriteFile(cdPath, []byte(`{"a":{"VG-JP-1.2.3.4": `+strconv.FormatFloat(until, 'f', 0, 64)+`}}`), 0o600)
	if got := s.cooldownFilter("a", []string{"VG-JP-1.2.3.4", "VG-US-1.2.3.5"}); len(got) != 1 || got[0] != "VG-US-1.2.3.5" {
		t.Fatalf("legacy filter=%v", got)
	}
	_ = state
	code, body := call(s, "/cooldown?uid=a&mode=long&target=VG-US-1.2.3.5&cidr=24")
	if code != 200 || body["cidr"].(float64) != 24 {
		t.Fatalf("cidr cooldown code=%d body=%v", code, body)
	}
	if got := s.cooldownFilter("a", []string{"VG-US-1.2.3.9", "VG-US-1.2.4.1"}); len(got) != 1 || got[0] != "VG-US-1.2.4.1" {
		t.Fatalf("cidr filter=%v", got)
	}
}

func TestAliveFileNarrows(t *testing.T) {
	s, _ := newTestServer(t)
	alive := filepath.Join(t.TempDir(), "alive.json")
	os.WriteFile(alive, []byte(`{"nodes":[{"ip":"1.2.3.5"}]}`), 0o600)
	s.opt.AliveNodes = alive
	for i := 0; i < 2; i++ {
		code, body := call(s, "/register?uid=u"+strconv.Itoa(i))
		if code != 200 {
			t.Fatalf("code=%d body=%v", code, body)
		}
		if body["node"] != "VG-US-1.2.3.5" {
			t.Fatalf("alive narrowing picked %v", body["node"])
		}
	}
}

func TestNodeNotExist(t *testing.T) {
	s, _ := newTestServer(t)
	call(s, "/register?uid=a")
	code, body := call(s, "/node?uid=a&name=VG-XX-9")
	if code != 404 || !strings.Contains(body["error"].(string), "node not exist") {
		t.Fatalf("code=%d body=%v", code, body)
	}
}

func TestStateRoundTrip(t *testing.T) {
	s, state := newTestServer(t)
	call(s, "/register?uid=a")
	os.WriteFile(state, bytes.ReplaceAll(mustRead(t, state), []byte(`"a"`), []byte(`"z"`)), 0o600)
	s2 := New(Options{State: state, API: s.opt.API, Ports: []int{7911, 7912}, Bind: "127.0.0.1"})
	s2.logSink = func(string) {}
	if err := s2.load(); err != nil {
		t.Fatal(err)
	}
	if len(s2.SortedUIDs()) != 1 || s2.SortedUIDs()[0] != "z" {
		t.Fatalf("uids=%v", s2.SortedUIDs())
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The Python tracker sleeps 1s between /connections polls and releases the
// state lock; the port once locked s.mu without unlocking, so its second poll
// deadlocked itself and every API handler after it (seen on the live host).
func TestIdleTrackerThrottled(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		io.WriteString(w, `{"connections":[]}`)
	}))
	t.Cleanup(srv.Close)
	state := filepath.Join(t.TempDir(), "register.json")
	s := New(Options{State: state, API: srv.URL, Ports: []int{7911}, Bind: "127.0.0.1"})
	if s.idleTick != time.Second {
		t.Fatalf("idleTick = %v, want the Python 1s poll", s.idleTick)
	}
	s.idleTick = 20 * time.Millisecond
	go s.idleTracker()
	start := time.Now()
	for calls.Load() < 3 && time.Since(start) < time.Second {
		time.Sleep(5 * time.Millisecond)
	}
	done := make(chan int, 1)
	go func() {
		c, _ := call(s, "/status")
		done <- c
	}()
	select {
	case c := <-done:
		if c != 200 {
			t.Fatalf("/status = %d, want 200", c)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("/status blocked: idle tracker still holds s.mu")
	}
	if n := calls.Load(); n > 60 {
		t.Fatalf("/connections polled %d times in ~1s, want the 20ms tick honoured", n)
	}
}
