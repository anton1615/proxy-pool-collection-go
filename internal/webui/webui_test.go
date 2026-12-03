package webui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTest(t *testing.T, upstream string) *Server {
	t.Helper()
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "webui"), 0o755)
	os.MkdirAll(filepath.Join(dir, "shared-mihomo", "webui"), 0o755)
	os.WriteFile(filepath.Join(dir, "webui", "index.html"), []byte("<h1>shell</h1>"), 0o644)
	os.WriteFile(filepath.Join(dir, "webui", "ray.html"), []byte("<h1>ray</h1>"), 0o644)
	os.WriteFile(filepath.Join(dir, "shared-mihomo", "webui", "ui.html"), []byte("<h1>vg</h1>"), 0o644)
	cfg := `{"listen":"127.0.0.1","port":8787,
	 "host_allowlist":["127.0.0.1","localhost"],
	 "pools":{"vg":{"label":"VPNGate","upstream":"` + upstream + `","controller":"` + upstream + `"},
	          "foxy":{"label":"FoxyVPN","upstream":"` + upstream + `"}}}`
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(cfg), 0o644)
	return New(cfgPath, dir)
}

func do(t *testing.T, s *Server, method, path, host string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if headers != nil {
		for k, v := range headers {
			req.Header.Set(k, v)
		}
	}
	if host != "" {
		req.Host = host
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func TestHostGateAndShell(t *testing.T) {
	s := newTest(t, "http://127.0.0.1:1")
	if rec := do(t, s, "GET", "/", "evil.example", nil); rec.Code != 403 {
		t.Fatalf("host gate code=%d", rec.Code)
	}
	rec := do(t, s, "GET", "/", "127.0.0.1:8787", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "shell") {
		t.Fatalf("shell code=%d body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Server") != "PPC/1.0" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("headers=%v", rec.Header())
	}
}

func TestPoolsJS(t *testing.T) {
	s := newTest(t, "http://127.0.0.1:1")
	rec := do(t, s, "GET", "/pools.js", "127.0.0.1", nil)
	body := rec.Body.String()
	if !strings.HasPrefix(body, "const POOLS = ") || !strings.Contains(body, `"FoxyVPN"`) ||
		!strings.Contains(body, `"path":"/p/foxy/"`) {
		t.Fatalf("pools.js=%q", body)
	}
}

func TestTraversalAndUnknownPool(t *testing.T) {
	s := newTest(t, "http://127.0.0.1:1")
	for _, path := range []string{"/p/foxy/../secret", "/p/foxy//evil", "/p/foxy/%5Cx"} {
		if rec := do(t, s, "GET", path, "127.0.0.1", nil); rec.Code != 400 {
			t.Fatalf("%s code=%d body=%q", path, rec.Code, rec.Body.String())
		}
	}
	if rec := do(t, s, "GET", "/p/nope/x", "127.0.0.1", nil); rec.Code != 404 {
		t.Fatalf("unknown pool code=%d", rec.Code)
	}
}

func TestProxyAllowlistAndLocation(t *testing.T) {
	var seenPath, seenSecret string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path + "?" + r.URL.RawQuery
		seenSecret = r.Header.Get("X-Secret")
		if r.URL.Path == "/redirect" {
			w.Header().Set("Location", "/after")
			w.WriteHeader(302)
			return
		}
		io.WriteString(w, "up")
	}))
	defer up.Close()
	s := newTest(t, up.URL)
	rec := do(t, s, "GET", "/p/foxy/status?a=1", "127.0.0.1", map[string]string{"X-Secret": "nope"})
	if rec.Code != 200 || rec.Body.String() != "up" {
		t.Fatalf("proxy code=%d body=%q", rec.Code, rec.Body.String())
	}
	if seenPath != "/status?a=1" || seenSecret != "" {
		t.Fatalf("path=%q secret=%q", seenPath, seenSecret)
	}
	rec = do(t, s, "GET", "/p/foxy/redirect", "127.0.0.1", nil)
	if rec.Code != 302 || rec.Header().Get("Location") != "/p/foxy/after" {
		t.Fatalf("redirect code=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestVGUIStateShape(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status":
			io.WriteString(w, `{"count":2,"clients":{"demo":{"port":7911,"node":"vpn-a"},"other":{"port":7912,"node":"vpn-z"}}}`)
		case "/nodes":
			io.WriteString(w, `{"count":1,"nodes":["vpn-a"]}`)
		case "/providers/proxies/hub":
			io.WriteString(w, `{"proxies":[{"name":"vpn-a","alive":true}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	s := newTest(t, up.URL)
	rec := do(t, s, "GET", "/p/vg/ui-state", "127.0.0.1", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"alive": true`) ||
		!strings.Contains(rec.Body.String(), `"alive": null`) ||
		!strings.Contains(rec.Body.String(), `"host": "`+up.URL+`"`) {
		t.Fatalf("ui-state code=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := do(t, s, "GET", "/p/vg/", "127.0.0.1", nil); rec.Code != 200 ||
		!strings.Contains(rec.Body.String(), "vg") {
		t.Fatalf("vg static code=%d", rec.Code)
	}
}
