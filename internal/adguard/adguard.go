// Package adguard is the AdGuard account pool: one stable public port per
// client bound to one AdGuard account. An AdGuard exit is not a tunnel: every
// client connection opens a TLS(SNI) connection to a node and sends a CONNECT
// with the account's Proxy-Authorization. Ported from adguardpool.py.
package adguard

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/anton1615/proxy-pool-collection-go/internal/jsonfile"
)

const bytesPerGB = 1024 * 1024 * 1024

// Options mirrors the Python env knobs.
type Options struct {
	StatePath   string
	Ledger      string
	NodeTable   string
	BindHost    string
	PublicHost  string
	APIPort     int
	FrontBase   int
	QuotaSoft   float64
	Poll        time.Duration
	Idle        time.Duration
	NodeTimeout time.Duration
	MeterFlush  int
	// IdleTTL parks a relay that saw no client for this long; 0 disables.
	IdleTTL time.Duration
	// Dial is a test seam; nil dials the real node.
	Dial func(*Account, Node, string) (net.Conn, error)
}

// DefaultOptions resolves the env and defaults like the Python module.
func DefaultOptions() Options {
	cwd, _ := os.Getwd()
	return Options{
		StatePath:   envOr("AG_STATE", filepath.Join(cwd, "state.json")),
		Ledger:      envOr("AG_LEDGER", "/var/lib/adguard/accounts.jsonl"),
		NodeTable:   os.Getenv("AG_NODES"),
		BindHost:    envOr("AG_BIND_HOST", "127.0.0.1"),
		PublicHost:  os.Getenv("AG_PUBLIC_HOST"),
		APIPort:     envInt("AG_API_PORT", 8098),
		FrontBase:   envInt("AG_FRONT_BASE", 22000),
		QuotaSoft:   envFloat("AG_QUOTA_SOFT", 0.92),
		Poll:        time.Duration(envInt("AG_POLL", 120)) * time.Second,
		Idle:        time.Duration(envFloat("AG_IDLE", 120) * float64(time.Second)),
		NodeTimeout: time.Duration(envFloat("AG_NODE_TIMEOUT", 15) * float64(time.Second)),
		MeterFlush:  envInt("AG_METER_FLUSH", 256*1024),
		IdleTTL:     time.Duration(envInt("AG_IDLE_TTL", 1200)) * time.Second,
	}
}

// Node is an AdGuard entry: its address and the SNI front domain.
type Node struct {
	Address string `json:"address"`
	SNI     string `json:"sni"`
}

// Account is one ledger row plus the pool's own bookkeeping.
type Account struct {
	Email, User, Secret, Address, SNI string
	Cap, Used                         int64
	State                             string // free, bound, exhausted, dead
	BoundUID                          string
	// Stale marks an account the ledger dropped while a client still uses it.
	Stale bool
}

// Client is one public uid and its stable port.
type Client struct {
	UID      string
	Port     int
	Email    string
	Node     *Node
	Previous string
	History  []string
}

type accountState struct {
	Used     int64  `json:"used"`
	State    string `json:"state"`
	Cap      int64  `json:"cap"`
	BoundUID string `json:"bound_uid"`
}

type clientState struct {
	Port     int      `json:"port"`
	Email    string   `json:"email"`
	Node     *Node    `json:"node"`
	Previous string   `json:"previous"`
	History  []string `json:"history"`
}

type fileState struct {
	NextPort int                      `json:"next_port"`
	Month    string                   `json:"month"`
	Accounts map[string]*accountState `json:"accounts"`
	Clients  map[string]*clientState  `json:"clients"`
}

type skippedLine struct {
	Line   int    `json:"line"`
	Reason string `json:"reason"`
}

// Pool is the running account pool.
type Pool struct {
	opt Options

	mu          sync.Mutex
	accounts    map[string]*Account
	order       []string // account emails in first-seen order
	clients     map[string]*Client
	clientOrder []string
	relays      map[string]*Relay
	failures    map[[2]string]int // (email, node address) -> consecutive failures
	nodes       []Node
	nextPort    int
	month       string
	sig         string // ledger mtime and size
	skipped     []skippedLine

	parker *parker
}

// New loads the state file; callers run Serve to bind.
func New(opt Options) *Pool {
	if opt.StatePath == "" {
		opt = DefaultOptions()
	}
	_ = os.MkdirAll(filepath.Dir(opt.StatePath), 0o755)
	p := &Pool{opt: opt, accounts: map[string]*Account{}, clients: map[string]*Client{},
		relays: map[string]*Relay{}, failures: map[[2]string]int{},
		nextPort: opt.FrontBase, month: monthKey(), parker: newParker()}
	p.load()
	return p
}

func monthKey() string { return time.Now().In(time.Local).Format("2006-01") }

// load reads the state file; a missing or broken one reads as empty.
func (p *Pool) load() {
	data, err := os.ReadFile(p.opt.StatePath)
	if err != nil {
		return
	}
	var st fileState
	if json.Unmarshal(data, &st) != nil {
		return
	}
	if st.NextPort != 0 {
		p.nextPort = st.NextPort
	}
	if st.Month != "" {
		p.month = st.Month
	}
	for email, row := range st.Accounts {
		state := "free"
		if row.State != "" {
			state = row.State
		}
		p.accounts[email] = &Account{Email: email, Cap: row.Cap, Used: row.Used,
			State: state, BoundUID: row.BoundUID}
		p.order = append(p.order, email)
	}
	for uid, row := range st.Clients {
		p.clients[uid] = &Client{UID: uid, Port: row.Port, Email: row.Email, Node: row.Node,
			Previous: row.Previous, History: append([]string{}, row.History...)}
		p.clientOrder = append(p.clientOrder, uid)
	}
	sort.Strings(p.clientOrder)
}

// saveLocked writes state atomically; the caller holds mu.
func (p *Pool) saveLocked() {
	st := fileState{NextPort: p.nextPort, Month: p.month,
		Accounts: map[string]*accountState{}, Clients: map[string]*clientState{}}
	for email, a := range p.accounts {
		st.Accounts[email] = &accountState{Used: a.Used, State: a.State, Cap: a.Cap, BoundUID: a.BoundUID}
	}
	for uid, c := range p.clients {
		history := c.History
		if history == nil {
			history = []string{}
		}
		st.Clients[uid] = &clientState{Port: c.Port, Email: c.Email, Node: c.Node,
			Previous: c.Previous, History: history}
	}
	_ = jsonfile.WriteAtomic(p.opt.StatePath, st, jsonfile.Options{Indent: 1, SortKeys: true, Mode: 0o600})
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(key)); err == nil {
		return v
	}
	return def
}

func envFloat(key string, def float64) float64 {
	if v, err := strconv.ParseFloat(os.Getenv(key), 64); err == nil {
		return v
	}
	return def
}

// ---------------------------------------------------------------- ledger

// parseLedger reads the account ledger: a bad line is skipped and recorded,
// so one broken row never empties the pool.
func parseLedger(text []byte) ([]*Account, []skippedLine) {
	var rows []*Account
	var skipped []skippedLine
	sc := bufio.NewScanner(bytes.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for number := 1; sc.Scan(); number++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		var raw any
		if err := dec.Decode(&raw); err != nil {
			skipped = append(skipped, skippedLine{number, "not json"})
			continue
		}
		var trailing any
		if dec.Decode(&trailing) != io.EOF {
			skipped = append(skipped, skippedLine{number, "not json"})
			continue
		}
		row, why := parseRow(raw)
		if row == nil {
			skipped = append(skipped, skippedLine{number, why})
			continue
		}
		rows = append(rows, row)
	}
	return rows, skipped
}

// parseRow turns one ledger line into an Account; a nil row comes with why.
func parseRow(raw any) (*Account, string) {
	row, ok := raw.(map[string]any)
	if !ok {
		return nil, "not an object"
	}
	user := strings.TrimSpace(pyStr(row["proxy_user"]))
	secret := strings.TrimSpace(pyStr(row["proxy_pass"]))
	email := strings.TrimSpace(pyStr(row["email"]))
	node, _ := row["node"].(map[string]any)
	address, sni := pyStr(node["address"]), pyStr(node["sni"])
	switch {
	case email == "":
		return nil, "missing email"
	case user == "" || secret == "":
		return nil, "missing proxy credentials"
	case address == "" || sni == "":
		return nil, "missing node"
	}
	capGB, ok := pyFloat(row["quota_gb"])
	if !ok {
		return nil, "missing quota"
	}
	if capGB <= 0 {
		return nil, "no quota left"
	}
	return &Account{Email: email, User: user, Secret: secret,
		Address: address, SNI: sni, Cap: int64(capGB * bytesPerGB)}, ""
}

// pyStr is Python's str(value or "").
func pyStr(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case bool:
		if x {
			return "True"
		}
		return ""
	case string:
		return x
	case json.Number:
		return x.String()
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	}
	return fmt.Sprint(v)
}

// pyFloat is Python's float(value); false is a TypeError or ValueError.
func pyFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case nil, []any, map[string]any:
		return 0, false
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	case float64:
		return x, true
	}
	return 0, false
}

func loadNodeTable(path string) []Node {
	var rows []Node
	if path == "" {
		return rows
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return rows
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		address, sni, found := strings.Cut(line, "|")
		if !found {
			continue
		}
		rows = append(rows, Node{strings.TrimSpace(address), strings.TrimSpace(sni)})
	}
	return rows
}

// Refresh reloads the ledger when it changed: a broken read keeps the last
// copy, so half a file never empties the pool.
func (p *Pool) Refresh(force bool) bool {
	info, err := os.Stat(p.opt.Ledger)
	if err != nil {
		if force || p.sig != "" {
			logf("ledger unreadable: %v", err)
		}
		return false
	}
	sig := fmt.Sprintf("%d:%d", info.ModTime().UnixNano(), info.Size())
	if !force && sig == p.sig {
		return false
	}
	data, err := os.ReadFile(p.opt.Ledger)
	if err != nil {
		logf("ledger read failed: %v", err)
		return false
	}
	rows, skipped := parseLedger(data)
	p.mu.Lock()
	defer p.mu.Unlock()
	fresh := map[string]*Account{}
	var order []string
	for _, row := range rows {
		old := p.accounts[row.Email]
		merged := mergeAccount(old, row)
		bound := old != nil && old.State == "bound" && old.BoundUID != ""
		merged.Stale = false
		if !bound {
			merged.State, merged.BoundUID = "free", ""
			if old != nil && old.State != "" {
				merged.State = old.State
			}
		}
		if merged.Used >= merged.Cap {
			merged.State = "exhausted"
		}
		if _, seen := fresh[merged.Email]; !seen {
			order = append(order, merged.Email)
		}
		fresh[merged.Email] = merged
	}
	// An account the new ledger dropped keeps serving its client until the
	// client goes away; nothing else may take it.
	for _, email := range p.order {
		old := p.accounts[email]
		if _, kept := fresh[email]; kept || old == nil {
			continue
		}
		if old.State == "bound" && old.BoundUID != "" {
			kept := *old
			kept.Stale = true
			fresh[email] = &kept
			order = append(order, email)
		}
	}
	p.accounts, p.order = fresh, order
	p.skipped = skipped
	p.sig = sig
	p.nodes = p.collectNodesLocked()
	if len(skipped) > 0 {
		logf("ledger: %d line(s) skipped, first=%+v", len(skipped), skipped[0])
	}
	return true
}

// mergeAccount is dict(old, **row): the ledger row wins, the rest is kept.
func mergeAccount(old, row *Account) *Account {
	merged := &Account{State: "free"}
	if old != nil {
		*merged = *old
	}
	*merged = Account{Email: row.Email, User: row.User, Secret: row.Secret,
		Address: row.Address, SNI: row.SNI, Cap: row.Cap,
		Used: merged.Used, State: merged.State, BoundUID: merged.BoundUID, Stale: merged.Stale}
	return merged
}

func (p *Pool) collectNodesLocked() []Node {
	nodes := []Node{}
	seen := map[Node]bool{}
	for _, email := range p.order {
		a := p.accounts[email]
		if a == nil || a.Address == "" || seen[Node{a.Address, a.SNI}] {
			continue
		}
		seen[Node{a.Address, a.SNI}] = true
		nodes = append(nodes, Node{a.Address, a.SNI})
	}
	for _, n := range loadNodeTable(p.opt.NodeTable) {
		if seen[n] {
			continue
		}
		seen[n] = true
		nodes = append(nodes, n)
	}
	return nodes
}

func (p *Pool) rollMonth() bool {
	now := monthKey()
	p.mu.Lock()
	defer p.mu.Unlock()
	if now == p.month {
		return false
	}
	p.month = now
	for _, a := range p.accounts {
		a.Used = 0
		// An exhausted account still serving a client must not turn free:
		// a second client would take it.
		if a.State == "exhausted" && a.BoundUID == "" {
			a.State = "free"
		}
	}
	p.saveLocked()
	logf("month rolled to %s: allowances reset", now)
	return true
}

// ---------------------------------------------------------------- quota

func left(used, cap int64) int64 { return max(0, cap-used) }

func (p *Pool) spent(a *Account) bool {
	return float64(a.Used) >= float64(a.Cap)*p.opt.QuotaSoft
}

// freeAccountLocked returns the first free account in ledger order.
func (p *Pool) freeAccountLocked() *Account {
	for _, email := range p.order {
		if a := p.accounts[email]; a != nil && a.State == "free" {
			return a
		}
	}
	return nil
}

func (p *Pool) noteNodeOK(a *Account, n Node) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.failures, [2]string{a.Email, n.Address})
}

// noteNodeFailure records a node that failed for an account. A failure only
// says something about the node: the account is dead once it failed on two
// different nodes, or twice in a row when there is no other node.
func (p *Pool) noteNodeFailure(a *Account, n Node, detail string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := [2]string{a.Email, n.Address}
	p.failures[key]++
	tried, total := map[string]bool{}, 0
	for k, count := range p.failures {
		if k[0] != a.Email {
			continue
		}
		tried[k[1]] = true
		total += count
	}
	logf("node failure %s via %s: %s", maskEmail(a.Email), n.Address, clip(detail, 120))
	if len(tried) >= 2 || (len(p.nodes) < 2 && total >= 2) {
		p.markDeadLocked(a, "no usable node left")
	}
}

func (p *Pool) markDeadLocked(a *Account, detail string) {
	row := p.accounts[a.Email]
	if row == nil {
		return
	}
	row.State = "dead"
	row.BoundUID = ""
	p.saveLocked()
	logf("account dead %s: %s", maskEmail(a.Email), clip(detail, 120))
}

func (p *Pool) markDead(a *Account, detail string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.markDeadLocked(a, detail)
}

// addBytes meters traffic to an account and swaps its client once the
// soft limit is passed.
func (p *Pool) addBytes(email string, count int) {
	uid := ""
	p.mu.Lock()
	a := p.accounts[email]
	if a == nil {
		p.mu.Unlock()
		return
	}
	a.Used += int64(count)
	if a.State == "bound" {
		if a.Used >= a.Cap {
			a.State = "exhausted" // used up: serve it no more
			a.BoundUID = ""
		} else if p.spent(a) {
			uid = a.BoundUID
		}
	}
	p.mu.Unlock()
	if uid != "" {
		p.swap(uid, "quota")
	}
}

// clip shortens a log detail to n characters, like Python's detail[:n].
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// ---------------------------------------------------------------- nodes and clients

func (p *Pool) pickNodeLocked(exclude ...string) *Node {
	pool := []Node{}
	for _, n := range p.nodes {
		if !slicesContains(exclude, n.Address) {
			pool = append(pool, n)
		}
	}
	if len(pool) == 0 {
		return nil
	}
	n := pool[rand.IntN(len(pool))]
	return &n
}

// nextNode always answers: it is for register; rotate wants "none" as none.
func (p *Pool) nextNodeLocked(exclude ...string) *Node {
	if n := p.pickNodeLocked(exclude...); n != nil {
		return n
	}
	if len(p.nodes) == 0 {
		return nil
	}
	n := p.nodes[rand.IntN(len(p.nodes))]
	return &n
}

func (p *Pool) nextNode(exclude ...string) *Node {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.nextNodeLocked(exclude...)
}

func slicesContains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func (p *Pool) setNode(uid string, n Node) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c := p.clients[uid]; c != nil {
		c.Node = &n
		p.saveLocked()
	}
}

// current answers the account and node a connection should use; a nil
// account means the port answers 502.
func (p *Pool) current(uid string) (*Account, *Node) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := p.clients[uid]
	if c == nil {
		return nil, nil
	}
	a := p.accounts[c.Email]
	if a == nil || a.Address == "" {
		return nil, c.Node
	}
	// Out of quota with no spare: the port answers 502.
	if (a.State == "exhausted" || a.State == "dead") && p.freeAccountLocked() == nil {
		return nil, c.Node
	}
	if c.Node != nil {
		return a, c.Node
	}
	return a, &Node{a.Address, a.SNI}
}

// swap moves a client onto a free account; without one the old stays and the
// port keeps serving. It answers the account and node to use now.
func (p *Pool) swap(uid, reason string) (*Account, *Node) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.swapLocked(uid, reason)
}

func (p *Pool) swapLocked(uid, reason string) (*Account, *Node) {
	c := p.clients[uid]
	if c == nil {
		return nil, nil
	}
	old := p.accounts[c.Email]
	fresh := p.freeAccountLocked()
	if fresh == nil {
		return nil, c.Node
	}
	if old != nil {
		if reason == "quota" {
			old.State = "exhausted"
		} else if old.State == "bound" {
			old.State = "free"
		}
		old.BoundUID = ""
		c.Previous = old.Email
	}
	fresh.State = "bound"
	fresh.BoundUID = uid
	c.Email = fresh.Email
	n := Node{fresh.Address, fresh.SNI}
	if c.Node != nil {
		n = *c.Node
	}
	c.Node = &n
	p.saveLocked()
	logf("swap %s (%s) -> %s", uid, reason, maskEmail(fresh.Email))
	return fresh, c.Node
}

func (p *Pool) dial(a *Account, n Node, target string) (net.Conn, error) {
	if p.opt.Dial != nil {
		return p.opt.Dial(a, n, target)
	}
	return dialNode(a, n, target, p.opt.NodeTimeout)
}

// Close stops every relay and writes the meters.
func (p *Pool) Close() {
	p.mu.Lock()
	relays := make([]*Relay, 0, len(p.relays))
	for _, r := range p.relays {
		relays = append(relays, r)
	}
	p.relays = map[string]*Relay{}
	p.saveLocked()
	p.mu.Unlock()
	for _, r := range relays {
		r.close()
	}
}

func (p *Pool) removeClientLocked(uid string) {
	delete(p.clients, uid)
	delete(p.relays, uid)
	for i, u := range p.clientOrder {
		if u == uid {
			p.clientOrder = append(p.clientOrder[:i], p.clientOrder[i+1:]...)
			break
		}
	}
}

func logf(format string, args ...any) {
	fmt.Printf("[pool] "+format+"\n", args...)
}
