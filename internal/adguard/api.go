package adguard

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/anton1615/proxy-pool-collection-go/internal/jsonfile"
)

//go:embed ui.html
var uiHTML string

var uidRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// Run restores the relays, starts the supervisor and the idle parker, and
// serves the API until ctx ends.
func (p *Pool) Run(ctx context.Context) error {
	p.Refresh(true)
	p.mu.Lock()
	accounts, nodes := len(p.accounts), len(p.nodes)
	p.mu.Unlock()
	if nodes < 2 {
		logf("only %d node(s) known: rotate and the two-node dead rule stay off", nodes)
	}
	p.rollMonth()
	// Bind the API before any relay: a host whose address is not up yet must
	// fail here, and the supervisor's ensure pass starts the role again.
	ln, err := net.Listen("tcp", net.JoinHostPort(p.opt.BindHost, strconv.Itoa(p.opt.APIPort)))
	if err != nil {
		return err
	}
	p.Restore()
	srv := &http.Server{Handler: p.Handler(), ReadHeaderTimeout: 15 * time.Second}
	go p.superviseLoop(ctx)
	if p.opt.IdleTTL > 0 && p.parker != nil {
		go p.parkLoop(ctx)
	}
	logf("API on %s:%d front %d+ accounts=%d nodes=%d",
		p.opt.BindHost, p.opt.APIPort, p.opt.FrontBase, accounts, nodes)
	go func() {
		<-ctx.Done()
		p.Close()
		_ = srv.Close()
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Handler answers the API: register, rotate, delete, status, accounts, nodes, sub.
func (p *Pool) Handler() http.Handler { return http.HandlerFunc(p.route) }

func (p *Pool) route(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		p.write(w, 501, `{"error": "Unsupported method"}`, "application/json")
		return
	}
	q := r.URL.Query()
	switch r.URL.Path {
	case "/", "/index.html":
		p.write(w, 200, uiHTML, "text/html")
	case "/register":
		uid := q.Get("uid")
		if !uidRE.MatchString(uid) {
			p.writeJSON(w, 400, map[string]any{"ok": false,
				"error": "uid must match [A-Za-z0-9._-]{1,64}"})
			return
		}
		body, code := p.Register(uid)
		p.writeJSON(w, code, body)
	case "/rotate":
		body, code := p.Rotate(q.Get("uid"))
		p.writeJSON(w, code, body)
	case "/delete":
		p.writeJSON(w, 200, p.Delete(q.Get("uid")))
	case "/status":
		p.writeJSON(w, 200, p.Status())
	case "/accounts":
		p.writeJSON(w, 200, map[string]any{"accounts": p.AccountsJSON()})
	case "/nodes":
		p.mu.Lock()
		nodes := append([]Node{}, p.nodes...)
		p.mu.Unlock()
		p.writeJSON(w, 200, map[string]any{"count": len(nodes), "nodes": nodes})
	case "/sub":
		p.write(w, 200, p.Subscription(q.Get("uid")), "text/yaml")
	default:
		p.writeJSON(w, 404, map[string]any{"error": "not found"})
	}
}

func (p *Pool) write(w http.ResponseWriter, code int, body, ctype string) {
	w.Header().Set("Content-Type", ctype+"; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(body))
}

// writeJSON renders like the Python server: indent=1, keys in insertion order.
func (p *Pool) writeJSON(w http.ResponseWriter, code int, v any) {
	body, err := jsonfile.Encode(v, jsonfile.Options{Indent: 1})
	if err != nil {
		p.write(w, 500, `{"error": "encode failed"}`, "application/json")
		return
	}
	p.write(w, code, string(body), "application/json")
}

// ---------------------------------------------------------------- clients

// Register hands a uid its stable port and a free account. A known uid keeps
// its port; one whose relay went missing gets it back.
func (p *Pool) Register(uid string) (any, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c := p.clients[uid]; c != nil {
		if p.relays[uid] == nil {
			rel, err := startRelay(p, uid, c.Port)
			if err != nil {
				logf("register %s: cannot rebind port %d: %v", uid, c.Port, err)
				return map[string]any{"ok": false, "error": fmt.Sprintf("port %d unavailable", c.Port)}, 503
			}
			p.relays[uid] = rel
		}
		return p.clientJSONLocked(uid, nil), 200
	}
	if len(p.nodes) < 2 {
		return map[string]any{"ok": false,
			"error": fmt.Sprintf("node shortage: %d node(s) known, need 2", len(p.nodes))}, 503
	}
	account := p.freeAccountLocked()
	if account == nil {
		return map[string]any{"ok": false, "error": "no unused account left",
			"accounts": p.accountsJSONLocked()}, 503
	}
	node := p.nextNodeLocked()
	if node == nil {
		return map[string]any{"ok": false, "error": "no node known; seed a node table"}, 503
	}
	rel, err := startRelay(p, uid, p.nextPort)
	if err != nil {
		return map[string]any{"ok": false, "error": "cannot bind port: " + err.Error()}, 503
	}
	p.nextPort = max(p.nextPort, rel.port) + 1
	port := rel.port
	p.relays[uid] = rel
	account.State = "bound"
	account.BoundUID = uid
	p.clients[uid] = &Client{UID: uid, Port: port, Email: account.Email, Node: node, History: []string{}}
	p.clientOrder = append(p.clientOrder, uid)
	p.saveLocked()
	logf("register %s -> port %d account %s", uid, port, maskEmail(account.Email))
	return p.clientJSONLocked(uid, nil), 200
}

// Rotate moves a client to another node; port and account stay.
func (p *Pool) Rotate(uid string) (any, int) {
	p.mu.Lock()
	client := p.clients[uid]
	if client == nil {
		p.mu.Unlock()
		return map[string]any{"ok": false, "error": "unknown uid"}, 404
	}
	if len(p.nodes) < 2 {
		p.mu.Unlock()
		return map[string]any{"ok": false,
			"error": fmt.Sprintf("node shortage: %d node(s) known, need 2", len(p.nodes))}, 503
	}
	used := []string{}
	if client.Node != nil {
		used = append(used, client.Node.Address)
	}
	used = append(used, client.History...)
	node := p.pickNodeLocked(used...)
	if node == nil {
		p.mu.Unlock()
		return map[string]any{"ok": false, "error": "node shortage: no unused node left"}, 503
	}
	if client.Node != nil {
		client.History = append([]string{client.Node.Address}, client.History...)
		if len(client.History) > 8 {
			client.History = client.History[:8]
		}
	}
	client.Node = node
	p.saveLocked()
	rel := p.relays[uid]
	p.mu.Unlock()
	if rel != nil {
		rel.killIdle(0, time.Second)
	}
	return map[string]any{"ok": true, "uid": uid, "node": node.Address, "port": client.Port}, 200
}

// Delete releases a client's port and account.
func (p *Pool) Delete(uid string) map[string]any {
	p.mu.Lock()
	client := p.clients[uid]
	rel := p.relays[uid]
	p.removeClientLocked(uid)
	if client == nil {
		p.mu.Unlock()
		return map[string]any{"deleted": false}
	}
	if account := p.accounts[client.Email]; account != nil {
		if account.State == "bound" {
			account.State = "free"
		}
		account.BoundUID = ""
	}
	p.saveLocked()
	p.mu.Unlock()
	if rel != nil {
		rel.close()
	}
	logf("delete %s (port %d)", uid, client.Port)
	return map[string]any{"deleted": true, "port": client.Port}
}

// Restore brings the last configuration back; a client whose account left the
// ledger is let go.
func (p *Pool) Restore() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, uid := range append([]string{}, p.clientOrder...) {
		client := p.clients[uid]
		if client == nil {
			continue
		}
		account := p.accounts[client.Email]
		if account == nil || account.Stale {
			logf("restore %s: account gone from ledger", uid)
			p.removeClientLocked(uid)
			if account != nil {
				// Without credentials it must never be handed out again.
				account.State = "dead"
				account.BoundUID = ""
			}
			continue
		}
		rel, err := startRelay(p, uid, client.Port)
		if err != nil {
			logf("restore %s failed: %v", uid, err)
			continue
		}
		p.relays[uid] = rel
	}
	p.saveLocked()
}

// GB is a byte count in GiB with two decimals, printed the way Python prints it.
type GB float64

func (g GB) MarshalJSON() ([]byte, error) {
	s := strconv.FormatFloat(float64(g), 'f', -1, 64)
	if !strings.ContainsAny(s, ".eE") {
		s += ".0"
	}
	return []byte(s), nil
}

// gb is Python's round(nbytes / BYTES_PER_GB, 2).
func gb(n int64) GB {
	v, _ := strconv.ParseFloat(strconv.FormatFloat(float64(n)/bytesPerGB, 'f', 2, 64), 64)
	return GB(v)
}

func maskEmail(email string) string {
	local, domain, _ := strings.Cut(email, "@")
	if domain == "" {
		if email == "" {
			return ""
		}
		return email[:2] + "***"
	}
	if local == "" {
		local = "**"
	} else if len(local) > 2 {
		local = local[:2]
	}
	return local + "***@" + domain
}

type clientDoc struct {
	UID        string `json:"uid"`
	Port       int    `json:"port"`
	Account    string `json:"account"`
	Node       string `json:"node"`
	UsedGB     GB     `json:"used_gb"`
	CapGB      GB     `json:"cap_gb"`
	LeftGB     GB     `json:"left_gb"`
	State      string `json:"state"`
	StateLabel string `json:"state_label"`
	Previous   string `json:"previous"`
	// Parked is present only with lazy start on, like the other pools.
	Parked *bool `json:"parked,omitempty"`
}

// orderedMap marshals its pairs in insertion order, like a Python dict.
type orderedMap struct {
	keys []string
	vals map[string]any
}

func newOrdered() *orderedMap { return &orderedMap{vals: map[string]any{}} }

func (o *orderedMap) set(k string, v any) {
	if _, ok := o.vals[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.vals[k] = v
}

func (o *orderedMap) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, k := range o.keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		key, _ := json.Marshal(k)
		buf.Write(key)
		buf.WriteByte(':')
		val, err := json.Marshal(o.vals[k])
		if err != nil {
			return nil, err
		}
		buf.Write(val)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

type accountCounts struct {
	Total     int `json:"total"`
	Free      int `json:"free"`
	Bound     int `json:"bound"`
	Exhausted int `json:"exhausted"`
	Dead      int `json:"dead"`
}

type statusDoc struct {
	Clients  *orderedMap   `json:"clients"`
	Accounts accountCounts `json:"accounts"`
	Nodes    []Node        `json:"nodes"`
	Ledger   string        `json:"ledger"`
	Month    string        `json:"month"`
	Shortage bool          `json:"shortage"`
}

func (p *Pool) clientJSONLocked(uid string, freeAvailable *bool) *clientDoc {
	c := p.clients[uid]
	var account *Account
	if c != nil {
		account = p.accounts[c.Email]
	}
	node := ""
	if c != nil && c.Node != nil {
		node = c.Node.Address
	}
	var used, cap int64
	if account != nil {
		used, cap = account.Used, account.Cap
	}
	avail := freeAvailable
	if avail == nil {
		f := p.freeAccountLocked() != nil
		avail = &f
	}
	state, label := p.stateOfLocked(uid, account, *avail)
	doc := &clientDoc{UID: uid, Port: c.Port, Account: maskEmail(c.Email), Node: node,
		UsedGB: gb(used), CapGB: gb(cap), LeftGB: gb(left(used, cap)),
		State: state, StateLabel: label, Previous: maskEmail(c.Previous)}
	if p.opt.IdleTTL > 0 {
		rel := p.relays[uid]
		parked := rel != nil && rel.isParked()
		doc.Parked = &parked
	}
	return doc
}

func (p *Pool) stateOfLocked(uid string, account *Account, freeAvailable bool) (string, string) {
	switch {
	case account == nil:
		return "err", "帳號不在帳本"
	case p.relays[uid] == nil:
		return "muted", "尚未服務"
	case account.State == "dead":
		return "err", "帳號失效"
	case account.State == "exhausted" && !freeAvailable:
		return "err", "額度用盡且無備援"
	case p.spent(account):
		return "warn", "額度將盡"
	}
	return "ok", "服務中"
}

func (p *Pool) accountsJSONLocked() []map[string]any {
	out := []map[string]any{}
	for _, email := range p.order {
		a := p.accounts[email]
		if a == nil {
			continue
		}
		out = append(out, map[string]any{"email": maskEmail(a.Email), "state": a.State,
			"cap_gb": gb(a.Cap), "used_gb": gb(a.Used), "left_gb": gb(left(a.Used, a.Cap)),
			"bound_uid": a.BoundUID})
	}
	return out
}

// AccountsJSON lists the account pool.
func (p *Pool) AccountsJSON() []map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.accountsJSONLocked()
}

// Status is every client's state plus the account pool.
func (p *Pool) Status() statusDoc {
	p.mu.Lock()
	defer p.mu.Unlock()
	counts := accountCounts{Total: len(p.accounts)}
	for _, a := range p.accounts {
		switch a.State {
		case "free":
			counts.Free++
		case "bound":
			counts.Bound++
		case "exhausted":
			counts.Exhausted++
		case "dead":
			counts.Dead++
		}
	}
	clients := newOrdered()
	freeOK := counts.Free > 0
	for _, uid := range p.clientOrder {
		if p.clients[uid] != nil {
			clients.set(uid, p.clientJSONLocked(uid, &freeOK))
		}
	}
	return statusDoc{Clients: clients, Accounts: counts, Nodes: p.nodes,
		Ledger: fmt.Sprintf("%s (%d line(s) skipped)", p.opt.Ledger, len(p.skipped)),
		Month:  p.month, Shortage: counts.Free == 0}
}

// Subscription is the mihomo subscription for all clients or one uid.
func (p *Pool) Subscription(onlyUID string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	lines := []string{"proxies:"}
	picked := []string{}
	for _, uid := range p.clientOrder {
		if onlyUID == "" || uid == onlyUID {
			picked = append(picked, uid)
		}
	}
	host := p.opt.PublicHost
	if host == "" {
		host = p.opt.BindHost
	}
	names := []string{}
	for _, uid := range picked {
		c := p.clients[uid]
		if c == nil {
			continue
		}
		names = append(names, "ag-"+uid)
		lines = append(lines, fmt.Sprintf("  - name: ag-%s", uid), "    type: socks5",
			fmt.Sprintf("    server: %s", host), fmt.Sprintf("    port: %d", c.Port), "    udp: false")
	}
	if len(picked) == 0 {
		lines = append(lines, "  []")
	}
	name := strings.Join(names, ", ")
	if name == "" {
		name = "DIRECT"
	}
	lines = append(lines, "proxy-groups:", "  - name: AG", "    type: select",
		fmt.Sprintf("    proxies: [%s]", name), "rules:", "  - MATCH,AG")
	return strings.Join(lines, "\n") + "\n"
}

// ---------------------------------------------------------------- loops

func (p *Pool) superviseLoop(ctx context.Context) {
	tick := time.NewTicker(p.opt.Poll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			p.superviseOnce()
		}
	}
}

// superviseOnce swaps a client off a dead or nearly used up account. One bad
// round must not stop the loop.
func (p *Pool) superviseOnce() {
	defer func() {
		if r := recover(); r != nil {
			logf("supervise: %v", r)
		}
	}()
	p.Refresh(false)
	p.rollMonth()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, uid := range append([]string{}, p.clientOrder...) {
		client := p.clients[uid]
		if client == nil {
			continue
		}
		account := p.accounts[client.Email]
		if account == nil || account.Address == "" {
			continue
		}
		dead := account.State == "dead"
		if dead || p.spent(account) {
			reason := "quota"
			if dead {
				reason = "dead"
			}
			p.swapLocked(uid, reason)
		}
	}
	p.saveLocked()
}

// parkLoop parks every relay whose port saw no client for IdleTTL.
func (p *Pool) parkLoop(ctx context.Context) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			p.parkIdle()
		}
	}
}

func (p *Pool) parkIdle() {
	p.mu.Lock()
	relays := make([]*Relay, 0, len(p.relays))
	for _, r := range p.relays {
		relays = append(relays, r)
	}
	p.mu.Unlock()
	for _, r := range relays {
		r.park(p.opt.IdleTTL)
	}
}
