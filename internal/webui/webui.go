// Package webui is the one-URL shell: five tabs, proxied pool APIs, and the
// VPNGate/Rayobyte dashboards served statically.
// Ported from webui/server.py; the upstream build is fixed by config.
package webui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	serverHeader = "PPC/1.0"
)

var forwardReq = map[string]bool{"Accept": true, "Accept-Language": true,
	"Content-Type": true, "Content-Length": true, "Cache-Control": true,
	"If-None-Match": true, "If-Modified-Since": true}
var forwardResp = map[string]bool{"Content-Type": true, "Content-Length": true,
	"Cache-Control": true, "ETag": true, "Last-Modified": true, "Expires": true}

// Pool is one configured upstream.
type Pool struct {
	Label      string `json:"label"`
	TabPath    string `json:"tab_path"`
	Upstream   string `json:"upstream"`
	Controller string `json:"controller"`
}

// Config mirrors webui/config.json.
type Config struct {
	Listen        string          `json:"listen"`
	Port          int             `json:"port"`
	HostAllowlist []string        `json:"host_allowlist"`
	Pools         map[string]Pool `json:"pools"`
}

// Server is the shell.
type Server struct {
	ConfigPath string
	Root       string // repo checkout holding index.html and shared-mihomo/

	mu   sync.Mutex
	key  string
	cfg  *Config
	http *http.Client
}

// New resolves the asset root and config path.
func New(configPath, root string) *Server {
	if configPath == "" {
		configPath = os.Getenv("PPC_CONFIG")
	}
	if configPath == "" {
		configPath = filepath.Join(root, "webui", "config.json")
	}
	return &Server{ConfigPath: configPath, Root: root,
		http: &http.Client{Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// loadConfig caches by (mtime_ns,size) like the Python shell.
func (s *Server) loadConfig() (*Config, error) {
	st, err := os.Stat(s.ConfigPath)
	if err != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.cfg != nil {
			return s.cfg, nil
		}
		return nil, err
	}
	key := fmt.Sprintf("%d:%d", st.ModTime().UnixNano(), st.Size())
	s.mu.Lock()
	defer s.mu.Unlock()
	if key != s.key || s.cfg == nil {
		data, err := os.ReadFile(s.ConfigPath)
		if err != nil {
			return nil, err
		}
		cfg := &Config{}
		if err := json.Unmarshal(data, cfg); err != nil {
			return nil, err
		}
		s.cfg = cfg
		s.key = key
	}
	return s.cfg, nil
}

// Handler returns the shell handler.
func (s *Server) Handler() http.Handler {
	// No ServeMux: it cleans ".." with a 301 before the handler can reject it.
	return http.HandlerFunc(s.dispatch)
}

// Run serves until the process stops.
func (s *Server) Run() error {
	cfg, err := s.loadConfig()
	if err != nil {
		return err
	}
	listen := cfg.Listen
	if listen == "" {
		listen = "127.0.0.1"
	}
	port := cfg.Port
	if port == 0 {
		port = 8787
	}
	fmt.Fprintf(os.Stderr, "ppc shell on http://%s:%d\n", listen, port)
	srv := &http.Server{Addr: joinHostPort(listen, port), Handler: s.Handler(),
		ReadHeaderTimeout: 10 * time.Second}
	return srv.ListenAndServe()
}

func joinHostPort(host string, port int) string {
	return host + ":" + strconv.Itoa(port)
}

func (s *Server) allowed(cfg *Config, r *http.Request) bool {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	allowed := cfg.HostAllowlist
	if len(allowed) == 0 {
		allowed = []string{cfg.Listen}
	}
	if allowed[0] == "" {
		allowed = []string{"127.0.0.1"}
	}
	for _, a := range allowed {
		if host == a {
			return true
		}
	}
	return false
}

func (s *Server) dispatch(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.loadConfig()
	if err != nil {
		writeText(w, 500, "config unavailable: "+err.Error(), "")
		return
	}
	if !s.allowed(cfg, r) {
		writeText(w, 403, "host not allowed", serverHeader)
		return
	}
	path := r.URL.Path
	switch {
	case path == "/":
		body, err := os.ReadFile(filepath.Join(s.Root, "webui", "index.html"))
		if err != nil {
			writeText(w, 500, "shell unavailable: "+err.Error(), serverHeader)
			return
		}
		writeBody(w, 200, body, "text/html; charset=utf-8", serverHeader, nil)
	case path == "/pools.js":
		pools := map[string]map[string]string{}
		for pid, entry := range cfg.Pools {
			label := entry.Label
			if label == "" {
				label = pid
			}
			tab := entry.TabPath
			if tab == "" {
				tab = "/p/" + pid + "/"
			}
			pools[pid] = map[string]string{"label": label, "path": tab}
		}
		data, err := jsonMarshalNoEscape(pools)
		if err != nil {
			writeText(w, 500, err.Error(), serverHeader)
			return
		}
		writeText(w, 200, "const POOLS = "+string(data)+";\n",
			"application/javascript; charset=utf-8")
	case path == "/p/vg" || strings.HasPrefix(path, "/p/vg/"):
		rest := strings.TrimPrefix(path, "/p/vg/")
		if strings.HasPrefix(rest, "/") {
			writeText(w, 400, "bad path", serverHeader)
			return
		}
		switch {
		case rest == "ui-state":
			s.vgUIState(w, cfg)
		case rest == "" || rest == "index.html":
			s.staticUI(w, filepath.Join(s.Root, "shared-mihomo", "webui", "ui.html"), rest, "VPNGate")
		case strings.HasPrefix(rest, "api/"):
			s.proxy(w, r, cfg, "vg", strings.TrimPrefix(rest, "api/"))
		default:
			writeText(w, 404, "not found", serverHeader)
		}
	case path == "/p/ray" || strings.HasPrefix(path, "/p/ray/"):
		rest := strings.TrimPrefix(path, "/p/ray/")
		if strings.HasPrefix(rest, "/") {
			writeText(w, 400, "bad path", serverHeader)
			return
		}
		switch {
		case rest == "" || rest == "index.html":
			s.staticUI(w, filepath.Join(s.Root, "webui", "ray.html"), rest, "Rayobyte")
		case strings.HasPrefix(rest, "api/"):
			s.proxy(w, r, cfg, "ray", strings.TrimPrefix(rest, "api/"))
		default:
			writeText(w, 404, "not found", serverHeader)
		}
	case strings.HasPrefix(path, "/p/"):
		parts := strings.SplitN(strings.TrimPrefix(path, "/p/"), "/", 2)
		pool := parts[0]
		rest := ""
		if len(parts) > 1 {
			rest = parts[1]
		}
		s.proxy(w, r, cfg, pool, rest)
	default:
		writeText(w, 404, "not found", serverHeader)
	}
}

func (s *Server) staticUI(w http.ResponseWriter, path, rest, label string) {
	if rest != "" && rest != "index.html" {
		writeText(w, 404, "not found", serverHeader)
		return
	}
	body, err := os.ReadFile(path)
	if err != nil {
		writeText(w, 502, label+" dashboard not built yet", serverHeader)
		return
	}
	writeBody(w, 200, body, "text/html; charset=utf-8", serverHeader, nil)
}

// vgUIState aggregates register /status and /nodes with controller liveness.
func (s *Server) vgUIState(w http.ResponseWriter, cfg *Config) {
	vg, ok := cfg.Pools["vg"]
	if !ok {
		writeText(w, 502, `{"error": "vg pool not configured"}`, "application/json")
		return
	}
	api := strings.TrimRight(vg.Upstream, "/")
	ctrl := vg.Controller
	if ctrl == "" {
		ctrl = os.Getenv("SHARED_MIHOMO_API")
	}
	if ctrl == "" {
		ctrl = "http://127.0.0.1:7910"
	}
	ctrl = strings.TrimRight(ctrl, "/")
	get := func(url string, timeout time.Duration) (map[string]any, error) {
		c := &http.Client{Timeout: timeout}
		resp, err := c.Get(url)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		var out map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			return map[string]any{}, nil
		}
		return out, nil
	}
	status, err := get(api+"/status", 5*time.Second)
	if err != nil {
		writeText(w, 502, pyReprJSON(err), "application/json")
		return
	}
	nodes, _ := get(api+"/nodes", 5*time.Second)
	alive := map[string]bool{}
	if prov, err := get(ctrl+"/providers/proxies/hub", 2*time.Second); err == nil {
		if list, ok := prov["proxies"].([]any); ok {
			for _, item := range list {
				p, _ := item.(map[string]any)
				if p == nil {
					continue
				}
				name, _ := p["name"].(string)
				b, _ := p["alive"].(bool)
				alive[name] = b
			}
		}
	}
	clients := map[string]any{}
	if cm, ok := status["clients"].(map[string]any); ok {
		for uid, rec := range cm {
			m, _ := rec.(map[string]any)
			copy := map[string]any{}
			for k, v := range m {
				copy[k] = v
			}
			node, _ := m["node"].(string)
			if b, ok := alive[node]; ok {
				copy["alive"] = b
			} else {
				copy["alive"] = nil // register.py's answer carries the key for every client, known or not
			}
			clients[uid] = copy
		}
	}
	body, _ := json.MarshalIndent(map[string]any{"clients": clients,
		"nodes": orEmpty(nodes, "nodes"), "host": api}, "", "  ")
	writeBody(w, 200, body, "application/json", serverHeader, nil)
}

func orEmpty(m map[string]any, key string) any {
	if m == nil {
		return []any{}
	}
	if v, ok := m[key]; ok {
		return v
	}
	return []any{}
}

// proxy forwards /p/<pool>/<rest> to the configured upstream.
func (s *Server) proxy(w http.ResponseWriter, r *http.Request, cfg *Config, pool, rest string) {
	entry, ok := cfg.Pools[pool]
	if !ok {
		writeText(w, 404, "unknown pool", serverHeader)
		return
	}
	if strings.Contains(rest, "..") || strings.HasPrefix(rest, "/") ||
		strings.Contains(rest, "\\") || strings.HasPrefix(rest, "//") {
		writeText(w, 400, "bad path", serverHeader)
		return
	}
	base := strings.TrimRight(entry.Upstream, "/")
	u, err := url.Parse(base)
	if err != nil {
		writeText(w, 502, "upstream unreachable: "+err.Error(), serverHeader)
		return
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/" + escapePath(rest)
	u.RawQuery = r.URL.RawQuery
	req, err := http.NewRequestWithContext(r.Context(), r.Method, u.String(), r.Body)
	if err != nil {
		writeText(w, 502, "upstream unreachable: "+err.Error(), serverHeader)
		return
	}
	for k, vs := range r.Header {
		if forwardReq[http.CanonicalHeaderKey(k)] {
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
	}
	req.Host = u.Host
	resp, err := s.http.Do(req)
	if err != nil {
		writeText(w, 502, "upstream unreachable: "+err.Error(), serverHeader)
		return
	}
	defer resp.Body.Close()
	extra := map[string]string{}
	loc := resp.Header.Get("Location")
	if strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, "//") {
		extra["Location"] = "/p/" + pool + "/" + strings.TrimLeft(loc, "/")
	}
	h := w.Header()
	for k, vs := range resp.Header {
		if forwardResp[http.CanonicalHeaderKey(k)] {
			for _, v := range vs {
				h.Add(k, v)
			}
		}
	}
	for k, v := range extra {
		h.Set(k, v)
	}
	h.Set("Server", serverHeader)
	body, _ := io.ReadAll(resp.Body)
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(resp.StatusCode)
	w.Write(body)
}

// escapePath percent-encodes like urllib.parse.quote(safe="/%").
func escapePath(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c == '/' || c == '%' || isUnreserved(c) {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

func isUnreserved(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}

func writeText(w http.ResponseWriter, code int, body, contentType string) {
	if contentType == "" {
		contentType = "text/plain; charset=utf-8"
	}
	writeBody(w, code, []byte(body), contentType, "", nil)
}

func writeBody(w http.ResponseWriter, code int, body []byte, ctype, server string, extra map[string]string) {
	h := w.Header()
	h.Set("Content-Type", ctype)
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("Cache-Control", "no-store")
	if server != "" {
		h.Set("Server", server)
	}
	for k, v := range extra {
		h.Set(k, v)
	}
	w.WriteHeader(code)
	w.Write(body)
}

func jsonMarshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func pyReprJSON(err error) string {
	msg, _ := json.Marshal(map[string]string{"error": "URLError(" + err.Error() + ")"})
	return string(msg)
}
