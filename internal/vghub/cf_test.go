package vghub

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestCFPushStub(t *testing.T) {
	c := testConfig(t)
	os.MkdirAll(c.PublishDir, 0o755)
	files := map[string][]byte{
		"hub-nodes.json":   []byte(`{"total":2}`),
		"hub-stats.json":   []byte(`{"total":2}`),
		"hub-quality.json": []byte(`{}`),
		"hub-gpcfg.json":   []byte(`{"port":443}`),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(c.PublishDir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	puts := map[string][]byte{}
	var getOK bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/keys"):
			mu.Lock()
			getOK = true
			mu.Unlock()
			io.WriteString(w, `{"success":true}`)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/values/"):
			body, _ := io.ReadAll(r.Body)
			key, _ := url.PathUnescape(filepath.Base(r.URL.Path))
			if r.Header.Get("Authorization") != "Bearer test-token" {
				t.Errorf("bad auth header: %q", r.Header.Get("Authorization"))
			}
			mu.Lock()
			puts[key] = body
			mu.Unlock()
			io.WriteString(w, `{"success":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c.CFAPIBase = srv.URL
	c.CFAccountID = "acct"
	c.CFNamespaceID = "ns"
	c.CFEnvPath = filepath.Join(t.TempDir(), "cf.env")
	os.WriteFile(c.CFEnvPath, []byte("CF_API_TOKEN=\"test-token\"\n"), 0o600)

	result := c.PushKV(false)
	if result["ok"] != true {
		t.Fatalf("push result: %+v", result)
	}
	if !getOK {
		t.Fatal("token verification GET never ran")
	}
	if len(puts) != 4 {
		t.Fatalf("pushed %d keys: %+v", len(puts), puts)
	}
	for key, file := range map[string]string{
		"hub:nodes": "hub-nodes.json", "hub:stats": "hub-stats.json",
		"hub:quality": "hub-quality.json", "hub:gpcfg": "hub-gpcfg.json",
	} {
		if string(puts[key]) != string(files[file]) {
			t.Fatalf("%s body=%q want %q", key, puts[key], files[file])
		}
	}
}

func TestCFMissingTokenSkips(t *testing.T) {
	c := testConfig(t)
	c.CFEnvPath = filepath.Join(t.TempDir(), "absent.env")
	result := c.PushKV(false)
	if result["ok"] != false || result["skipped"] != "no cf.env" {
		t.Fatalf("missing token: %+v", result)
	}
	if rc := c.VerifyTokenCmd(); rc != 1 {
		t.Fatalf("verify rc=%d", rc)
	}
}

func TestCFDryRun(t *testing.T) {
	c := testConfig(t)
	os.MkdirAll(c.PublishDir, 0o755)
	os.WriteFile(filepath.Join(c.PublishDir, "hub-nodes.json"), []byte(`{"total":1}`), 0o644)
	c.CFEnvPath = filepath.Join(t.TempDir(), "cf.env")
	os.WriteFile(c.CFEnvPath, []byte("CF_API_TOKEN=tok\n"), 0o600)
	var puts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			io.WriteString(w, "{}")
			return
		}
		puts++
	}))
	defer srv.Close()
	c.CFAPIBase = srv.URL
	c.CFAccountID, c.CFNamespaceID = "a", "n"
	result := c.PushKV(true)
	if puts != 0 {
		t.Fatalf("dry run performed %d PUTs", puts)
	}
	pushed, _ := result["pushed"].([]string)
	if len(pushed) != 1 || pushed[0] != "hub:nodes" {
		t.Fatalf("dry-run pushed: %+v", result)
	}
}

func TestMainFlags(t *testing.T) {
	c := testConfig(t)
	c.CFEnvPath = filepath.Join(t.TempDir(), "absent.env")
	if rc := Main([]string{"--verify-token"}, c); rc != 1 {
		t.Fatalf("verify-token rc=%d", rc)
	}
	if rc := Main([]string{"--bogus"}, c); rc != 2 {
		t.Fatalf("bad flag rc=%d", rc)
	}
}

var _ = json.Marshal

func TestCFSkipsAbsentPublishFile(t *testing.T) {
	c := testConfig(t)
	os.MkdirAll(c.PublishDir, 0o755)
	os.WriteFile(filepath.Join(c.PublishDir, "hub-nodes.json"), []byte(`{"total":1}`), 0o644)
	c.CFEnvPath = filepath.Join(t.TempDir(), "cf.env")
	os.WriteFile(c.CFEnvPath, []byte("CF_API_TOKEN=tok\n"), 0o600)
	var puts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			io.WriteString(w, "{}")
			return
		}
		puts = append(puts, filepath.Base(r.URL.Path))
		io.WriteString(w, "{}")
	}))
	defer srv.Close()
	c.CFAPIBase = srv.URL
	c.CFAccountID, c.CFNamespaceID = "a", "n"
	result := c.PushKV(false)
	if result["ok"] != true {
		t.Fatalf("absent files must not fail the round: %+v", result)
	}
	if len(puts) != 1 || puts[0] != "hub:nodes" {
		t.Fatalf("puts=%v", puts)
	}
}
