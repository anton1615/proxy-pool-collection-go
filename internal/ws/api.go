package ws

import (
	_ "embed"
	"encoding/json"
	"math"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed ui.html
var uiHTML []byte

// Handler serves the pool API and optional token-scoped UI.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.route)
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	q := r.URL.Query()
	viaUI := false
	if s.opt.UIToken != "" {
		prefix := "/" + s.opt.UIToken
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			viaUI = true
			path = strings.TrimPrefix(path, prefix)
			if path == "" {
				path = "/"
			}
		}
	}
	if path == "/" && viaUI {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(uiHTML)
		return
	}
	switch {
	case path == "/ui-state":
		s.writeJSON(w, 200, s.uiState())
	case path == "/" || path == "/ui":
		s.writeJSON(w, 200, map[string]any{"service": "windscribe-pool",
			"front_base": s.opt.FrontBase, "public_host": s.opt.PublicHost,
			"ui": s.opt.UIToken != "", "endpoints": []string{"/status", "/register",
				"/country", "/rotate", "/accounts", "/nodes", "/sub", "/delete", "/ui-state"}})
	case path == "/status":
		s.writeJSON(w, 200, s.status())
	case path == "/accounts":
		s.writeJSON(w, 200, map[string]any{"accounts": s.accounts()})
	case path == "/accounts/reset":
		label := q.Get("label")
		s.mu.Lock()
		f := false
		s.markLocked(label, &f, &f, "manual reset")
		s.mu.Unlock()
		s.writeJSON(w, 200, map[string]any{"ok": true, "label": label})
	case path == "/nodes":
		s.handleNodes(w, q.Get("country"))
	case path == "/sub":
		s.writeText(w, 200, s.sub(q.Get("uid")), "text/yaml")
	case path == "/rotate":
		s.handleRotate(w, q)
	case path == "/country":
		s.handleCountry(w, q)
	case path == "/delete":
		s.writeJSON(w, 200, map[string]any{"deleted": s.deleteNode(q.Get("uid"))})
	case path == "/register":
		if r.Method != http.MethodPost {
			s.writeJSON(w, 404, map[string]any{"error": "not found"})
			return
		}
		s.handleRegister(w, q)
	default:
		s.writeJSON(w, 404, map[string]any{"error": "not found"})
	}
}

func (s *Server) handleRegister(w http.ResponseWriter, q map[string][]string) {
	get := func(k string) string { return first(q, k) }
	uid := get("uid")
	if uid == "" {
		s.writeJSON(w, 400, map[string]any{"error": "uid required"})
		return
	}
	s.mu.Lock()
	meta := s.st.Nodes[uid]
	_, live := s.nodes[uid]
	s.mu.Unlock()
	if meta != nil && meta.Cred != "" && live {
		s.writeJSON(w, 200, flatNode(uid, s.nodeJSON(uid)))
		return
	}
	var node *Node
	if get("node") != "" {
		node = &Node{IP: get("node"), Hostname: get("node"), Country: get("cc")}
	} else {
		node = s.pickNode(get("country"))
	}
	if node == nil {
		s.writeJSON(w, 400, map[string]any{"ok": false, "error": "no free node (country has none?)"})
		return
	}
	if _, err := s.ensureNode(uid, node); err != "" {
		s.writeJSON(w, 500, map[string]any{"ok": false, "error": err})
		return
	}
	s.writeJSON(w, 200, flatNode(uid, s.nodeJSON(uid)))
}

func flatNode(uid string, node map[string]any) map[string]any {
	out := map[string]any{"ok": true}
	for k, v := range node {
		out[k] = v
	}
	return out
}

func (s *Server) handleNodes(w http.ResponseWriter, country string) {
	pool := s.freeNodes(false)
	cc := strings.ToUpper(country)
	if cc != "" {
		var hits []Node
		for _, n := range pool {
			if nodeCountry(n) == cc {
				hits = append(hits, n)
			}
		}
		pool = hits
	}
	counts := map[string]int{}
	for _, n := range s.freeNodes(false) {
		counts[nodeCountry(n)]++
	}
	s.writeJSON(w, 200, map[string]any{"country": nilIfEmpty(cc),
		"countries": counts, "free_nodes": pool})
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (s *Server) handleRotate(w http.ResponseWriter, q map[string][]string) {
	cc := first(q, "country")
	uid := first(q, "uid")
	node, meta, err := s.rotateNodeFor(uid, cc, first(q, "key"))
	if node == nil {
		s.writeJSON(w, 404, map[string]any{"ok": false, "error": "no free node for that country"})
		return
	}
	if uid != "" && err != "" {
		s.writeJSON(w, 500, map[string]any{"ok": false, "error": err, "node_ip": node.IP})
		return
	}
	key := "ALL"
	if cc != "" {
		key = strings.ToUpper(cc)
	}
	s.mu.Lock()
	rot := s.st.Rotate[key]
	pos, size := 0, 0
	if rot != nil {
		pos, size = rot.Pos, rot.Size
	}
	s.mu.Unlock()
	progress := strconv.Itoa(pos) + "/" + strconv.Itoa(size)
	if uid != "" {
		s.writeJSON(w, 200, map[string]any{"ok": true, "uid": uid, "node": node.Hostname,
			"node_ip": node.IP, "country": node.Country, "public_port": meta.PublicPort,
			"progress": progress})
		return
	}
	s.writeJSON(w, 200, map[string]any{"ok": true, "node": node.Hostname,
		"node_ip": node.IP, "country": node.Country, "progress": progress})
}

func (s *Server) handleCountry(w http.ResponseWriter, q map[string][]string) {
	uid := first(q, "uid")
	if uid == "" {
		s.writeJSON(w, 400, map[string]any{"error": "uid required"})
		return
	}
	var node *Node
	if first(q, "node") != "" {
		node = &Node{IP: first(q, "node"), Hostname: first(q, "node"), Country: first(q, "cc")}
	} else {
		node = s.pickNode(first(q, "country"))
	}
	if node == nil {
		s.writeJSON(w, 400, map[string]any{"error": "no free node for that country"})
		return
	}
	meta, err := s.switchNode(uid, *node)
	if err != "" {
		s.writeJSON(w, 500, map[string]any{"error": err})
		return
	}
	s.writeJSON(w, 200, map[string]any{"ok": true, "uid": uid, "node": node.Hostname,
		"node_ip": node.IP, "public_port": meta.PublicPort})
}

func (s *Server) status() map[string]any {
	s.mu.Lock()
	uids := make([]string, 0, len(s.st.Nodes))
	for uid := range s.st.Nodes {
		uids = append(uids, uid)
	}
	s.mu.Unlock()
	sort.Strings(uids)
	nodes := make([]any, 0, len(uids))
	for _, uid := range uids {
		nodes = append(nodes, s.nodeJSON(uid))
	}
	age := any(nil)
	if st, err := os.Stat(s.opt.Serverlist); err == nil {
		age = time.Since(st.ModTime()).Seconds()
	}
	return map[string]any{"nodes": nodes, "accounts": s.accounts(),
		"free_nodes": len(s.freeNodes(false)), "serverlist_age": age}
}

func (s *Server) nodeJSON(uid string) map[string]any {
	s.mu.Lock()
	var copyMeta *NodeMeta
	if m := s.st.Nodes[uid]; m != nil {
		c := *m
		c.Batch = append([]string(nil), m.Batch...)
		c.Slots = nil
		copyMeta = &c
	}
	var relay *Relay
	var tun *Tunnel
	parked := false
	if n := s.nodes[uid]; n != nil {
		relay, tun, parked = n.relay, n.cur, n.parked
	}
	s.mu.Unlock()
	meta := copyMeta
	if meta == nil {
		return map[string]any{"uid": uid}
	}
	host := s.opt.PublicHost
	out := map[string]any{
		"uid":         meta.UID,
		"public_port": meta.PublicPort,
		"socks":       "socks5://" + host + ":" + strconv.Itoa(meta.PublicPort),
		"http":        "http://" + host + ":" + strconv.Itoa(meta.PublicPort),
		"country":     meta.Country,
		"node":        meta.Node,
		"node_ip":     meta.NodeIP,
		"cred":        meta.Cred,
		"batch":       append([]string(nil), meta.Batch...),
		"quota":       s.quotaView(meta),
		"created_at":  meta.CreatedAt,
		"up":          tun != nil && tun.Up(),
	}
	if parked {
		out["parked"] = true
	}
	if relay != nil {
		out["active"] = relay.Active()
	}
	return out
}

func (s *Server) quotaView(meta *NodeMeta) map[string]any {
	if meta.Cred == "" {
		return nil
	}
	var acct *Account
	for _, a := range loadAccounts(s.opt.AccDir) {
		if labelOf(a) == meta.Cred {
			aa := a
			acct = &aa
			break
		}
	}
	if acct == nil {
		return nil
	}
	s.mu.Lock()
	st := s.acctStateLocked(meta.Cred)
	used := s.acctUsedLocked(meta.Cred)
	limit := s.acctLimitLocked(*acct)
	exhausted, bad, reported := st.Exhausted, st.Bad, st.Reported
	s.mu.Unlock()
	var pct any
	if limit > 0 {
		pct = math.Round(float64(used)/float64(limit)*1000) / 10
	}
	return map[string]any{"label": meta.Cred, "used_bytes": used, "limit_bytes": limit,
		"pct": pct, "exhausted": exhausted, "bad": bad, "reported": reported}
}

func (s *Server) accounts() []any {
	s.mu.Lock()
	used := s.inUseLabelsLocked()
	out := make([]any, 0)
	for _, a := range loadAccounts(s.opt.AccDir) {
		label := labelOf(a)
		st := s.acctStateLocked(label)
		u := s.acctUsedLocked(label)
		lim := s.acctLimitLocked(a)
		var pct any
		if lim > 0 {
			pct = math.Round(float64(u)/float64(lim)*1000) / 10
		}
		out = append(out, map[string]any{"label": label, "in_use": used[label],
			"used_bytes": u, "limit_bytes": lim, "pct": pct, "bad": st.Bad,
			"exhausted": st.Exhausted, "datacenter": a.Datacenter, "node": a.Node,
			"last_error": st.LastError, "reported": st.Reported})
	}
	s.mu.Unlock()
	return out
}

func (s *Server) uiState() map[string]any {
	accts := s.accounts()
	s.mu.Lock()
	uids := make([]string, 0, len(s.st.Nodes))
	for uid := range s.st.Nodes {
		uids = append(uids, uid)
	}
	s.mu.Unlock()
	sort.Strings(uids)
	instances := make([]any, 0, len(uids))
	for _, uid := range uids {
		instances = append(instances, s.nodeJSON(uid))
	}
	total, inUse, bad, exhausted := len(accts), 0, 0, 0
	var usedSum, limitSum int64
	for _, raw := range accts {
		a := raw.(map[string]any)
		if a["in_use"].(int) > 0 {
			inUse++
		}
		if a["bad"].(bool) {
			bad++
		}
		if a["exhausted"].(bool) {
			exhausted++
		}
		usedSum += a["used_bytes"].(int64)
		limitSum += a["limit_bytes"].(int64)
	}
	host := s.opt.PublicHost
	if host == "" {
		host = s.opt.BindHost
	}
	return map[string]any{"host": host, "instances": instances,
		"countries": s.countryNames(), "accounts": map[string]any{"total": total,
			"in_use": inUse, "bad": bad, "exhausted": exhausted,
			"used_bytes": usedSum, "limit_bytes": limitSum}}
}

func (s *Server) sub(onlyUID string) string {
	s.mu.Lock()
	uids := make([]string, 0, len(s.st.Nodes))
	for uid := range s.st.Nodes {
		if onlyUID == "" || uid == onlyUID {
			uids = append(uids, uid)
		}
	}
	sort.Strings(uids)
	type entry struct {
		uid  string
		port int
	}
	var picked []entry
	for _, uid := range uids {
		picked = append(picked, entry{uid: uid, port: s.st.Nodes[uid].PublicPort})
	}
	s.mu.Unlock()
	host := s.opt.PublicHost
	lines := []string{"proxies:"}
	for _, e := range picked {
		lines = append(lines, "  - name: ws-"+e.uid, "    type: socks5",
			"    server: "+host, "    port: "+strconv.Itoa(e.port), "    udp: false")
	}
	if len(picked) == 0 {
		lines = append(lines, "  []")
	}
	names := make([]string, 0, len(picked))
	for _, e := range picked {
		names = append(names, "ws-"+e.uid)
	}
	if len(picked) == 0 {
		lines = append(lines, "proxy-groups:", "  - name: WS", "    type: select",
			"    proxies: [DIRECT]")
	} else {
		lines = append(lines, "proxy-groups:", "  - name: WS", "    type: select",
			"    proxies: ["+strings.Join(names, ", ")+"]")
	}
	lines = append(lines, "rules:", "  - MATCH,WS")
	return strings.Join(lines, "\n") + "\n"
}

func first(q map[string][]string, k string) string {
	if v := q[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func (s *Server) writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	_ = enc.Encode(v)
}

func (s *Server) writeText(w http.ResponseWriter, code int, body, ctype string) {
	w.Header().Set("Content-Type", ctype+"; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(body))
}

// Run starts the pool: ingest, restore, supervise and serve.
func (s *Server) Run() error {
	s.ingestInbox()
	s.mu.Lock()
	s.rollMonthLocked()
	uids := make([]string, 0, len(s.st.Nodes))
	for uid := range s.st.Nodes {
		uids = append(uids, uid)
	}
	s.mu.Unlock()
	logf("API on %s:%d front %d+ inner %d+ public %s accounts=%d free_nodes=%d",
		s.opt.BindHost, s.opt.APIPort, s.opt.FrontBase, s.opt.InnerBase,
		s.opt.PublicHost, len(loadAccounts(s.opt.AccDir)), len(s.freeNodes(false)))
	if s.opt.UIToken != "" {
		if strings.Contains(s.opt.UIToken, "/") {
			logf("UI_TOKEN 不可含 '/',web ui 停用")
			s.opt.UIToken = ""
		} else {
			logf("web ui on http://%s:%d/%s/", s.opt.BindHost, s.opt.APIPort, s.opt.UIToken)
		}
	}
	for _, uid := range uids {
		s.mu.Lock()
		meta := s.st.Nodes[uid]
		if meta != nil {
			meta.Restore = true
		}
		s.mu.Unlock()
		if _, err := s.ensureNode(uid, nil); err != "" {
			logf("restore %s: %s", uid, err)
			if _, err2 := s.reprovision(uid); err2 != "" {
				logf("restore %s: retry failed (%s)", uid, err2)
			} else {
				logf("restore %s: ok on another server", uid)
			}
		} else {
			logf("restore %s: ok", uid)
		}
	}
	go s.parkLoop()
	go s.superviseLoop()
	srv := &http.Server{Addr: net.JoinHostPort(s.opt.BindHost, strconv.Itoa(s.opt.APIPort)),
		Handler:           s.Handler(),
		ReadHeaderTimeout: 15 * time.Second}
	return srv.ListenAndServe()
}
