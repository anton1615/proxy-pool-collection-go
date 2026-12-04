// Package foxy serves the foxyvpn front: HTTP API, one stable SOCKS front per
// uid, and supervised foxyvpn backends. Ported from wrapper/wrapper.py.
package foxy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/anton1615/proxy-pool-collection-go/internal/eventlog"
	"github.com/anton1615/proxy-pool-collection-go/internal/foxyclient"
	"github.com/anton1615/proxy-pool-collection-go/internal/front"
	"github.com/anton1615/proxy-pool-collection-go/internal/jsonw"
	"github.com/anton1615/proxy-pool-collection-go/internal/portalloc"
	"github.com/anton1615/proxy-pool-collection-go/internal/store"
	"github.com/anton1615/proxy-pool-collection-go/internal/supervise"
)

const (
	tokensPerInstance = 5
	readyTimeout      = 30 * time.Second
	swapDrain         = 300 * time.Second
	retireStop        = 10 * time.Second
	serverListMaxAge  = 10 * time.Minute
	accountRefresh    = 10 * time.Minute
	parkEvery         = 30 * time.Second
)

// Options mirror the wrapper's flags; additions are new flags only (KTD5).
type Options struct {
	Pool         string
	AuthDir      string
	PoolDir      string
	DB           string
	FoxyBin      string
	GoBackend    bool
	APIHost      string
	BindHost     string
	APIPort      int
	UIToken      string
	PublicBase   int
	InternalBase int
	ReadyTimeout time.Duration
	Guardian     string
	ProbeEvery   time.Duration
	RotateFrac   float64

	// IdleTTL parks a backend after this much idle time; zero never parks.
	IdleTTL time.Duration
	// Probe is injected by tests; production uses the FxA/Guardian client.
	Probe func(string) (ProbeResult, error)
	// FetchServers is injected by tests; production reads Remote Settings.
	FetchServers func(context.Context) (map[string]foxyclient.ServerListEntry, error)
}

// ProbeResult is one quota probe outcome.
type ProbeResult struct {
	Quota foxyclient.Quota
	Dead  bool
}

// Instance is one client port with its front and backend.
type Instance struct {
	UID          string
	PublicPort   int
	InternalPort int
	Country      string
	Proxy        string
	Tokens       []string
	CreatedAt    float64
	RotatedAt    float64
	Why          string

	front   *front.Server
	backend *supervise.Proc
	// parked is an idle backend stopped on purpose; the next connection
	// restarts it. wake serializes those restarts and wakeAt spaces the failed
	// ones. Every field is guarded by Pool.mu.
	parked    bool
	wake      sync.Mutex
	wakeFails int
	wakeAt    time.Time
}

// Account is one pool token row.
type Account struct {
	Token      string
	Email      string
	UID        string
	QuotaMax   int64
	QuotaLeft  int64
	QuotaReset string
	State      string
	Assigned   string
}

// Pool is the foxy role.
type Pool struct {
	opt    Options
	client *foxyclient.Client
	db     *store.DB
	ports  *portalloc.Allocator
	events *eventlog.Log

	mu       sync.Mutex
	inst     map[string]*Instance
	backoff  map[string]int
	retiring []*supervise.Proc

	healAt map[string]time.Time

	serversMu sync.Mutex
	serversAt time.Time
	servers   map[string]foxyclient.ServerListEntry

	srv    *http.Server
	closed chan struct{}
	once   sync.Once
}

// New opens state and loads instances.
func New(opt Options) (*Pool, error) {
	if opt.APIHost == "" {
		opt.APIHost = "127.0.0.1"
	}
	if opt.APIPort == 0 {
		opt.APIPort = 8080
	}
	if opt.PublicBase == 0 {
		opt.PublicBase = 20000
	}
	if opt.InternalBase == 0 {
		opt.InternalBase = 30000
	}
	if opt.ReadyTimeout == 0 {
		opt.ReadyTimeout = readyTimeout
	}
	if opt.ProbeEvery == 0 {
		opt.ProbeEvery = 15 * time.Minute
	}
	if opt.RotateFrac == 0 {
		opt.RotateFrac = 0.05
	}
	if opt.Guardian == "" {
		opt.Guardian = os.Getenv("FOXYVPN_GUARDIAN")
	}
	if opt.FoxyBin == "" {
		opt.FoxyBin = os.Getenv("FOXYVPN_BIN")
	}
	if opt.FoxyBin == "" {
		opt.FoxyBin = "foxyvpn"
	}
	if err := os.MkdirAll(opt.PoolDir, 0o700); err != nil {
		return nil, err
	}
	db, err := store.Open(opt.DB, store.FoxySchema)
	if err != nil {
		return nil, err
	}
	events, err := eventlog.Open(filepath.Join(opt.PoolDir, "events.jsonl"))
	if err != nil {
		db.Close()
		return nil, err
	}
	if opt.Probe == nil {
		opt.Probe = nil // production probe is bound after client construction
	}
	p := &Pool{opt: opt, db: db, ports: &portalloc.Allocator{Counter: db}, events: events,
		inst: map[string]*Instance{}, backoff: map[string]int{}, closed: make(chan struct{}),
		healAt: map[string]time.Time{}}
	p.client = foxyclient.New()
	if p.opt.Guardian != "" {
		p.client.Guardian = p.opt.Guardian
	}
	if p.opt.Probe == nil {
		p.opt.Probe = p.networkProbe
	}
	if err := p.loadInstances(); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

// Run serves the API until ctx ends.
func (p *Pool) Run(ctx context.Context) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", p.route)
	p.srv = &http.Server{
		Addr:              net.JoinHostPort(p.opt.APIHost, strconv.Itoa(p.opt.APIPort)),
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	p.refreshAccounts()
	go p.restoreAll()
	go p.loops(ctx)
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), retireStop)
		defer cancel()
		_ = p.srv.Shutdown(shutdown)
	}()
	err := p.srv.ListenAndServe()
	p.Close()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func (p *Pool) loops(ctx context.Context) {
	rec := time.NewTicker(time.Second)
	flush := time.NewTicker(5 * time.Second)
	slow := time.NewTicker(time.Minute)
	probe := time.NewTicker(p.opt.ProbeEvery)
	refresh := time.NewTicker(accountRefresh)
	park := time.NewTicker(parkEvery)
	defer rec.Stop()
	defer flush.Stop()
	defer slow.Stop()
	defer probe.Stop()
	defer refresh.Stop()
	defer park.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.closed:
			return
		case <-rec.C:
			p.recoverOnce()
		case <-flush.C:
			p.flushAll()
		case <-slow.C:
			p.rotationCheck()
			p.healCheck()
		case <-refresh.C:
			p.refreshAccounts()
		case <-probe.C:
			go p.probeAll()
		case <-park.C:
			p.parkIdle()
		}
	}
}

// Close stops every front and backend.
func (p *Pool) Close() error {
	p.once.Do(func() {
		close(p.closed)
		p.mu.Lock()
		for _, in := range p.inst {
			p.stopLocked(in)
		}
		for _, old := range p.retiring {
			old.Stop(retireStop)
		}
		p.mu.Unlock()
		p.events.Close()
		p.db.Close()
	})
	return nil
}

func (p *Pool) stopLocked(in *Instance) {
	if in.front != nil {
		in.front.Close()
		in.front = nil
	}
	if in.backend != nil {
		in.backend.Stop(retireStop)
		in.backend = nil
	}
}

func (p *Pool) flushAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, in := range p.inst {
		if in.front != nil {
			in.front.Flush(front.Target{UID: in.UID, Backend: p.backendAddr(in)})
		}
	}
}

func (p *Pool) backendAddr(in *Instance) string {
	return fmt.Sprintf("127.0.0.1:%d", in.InternalPort)
}

func (p *Pool) loadInstances() error {
	for _, in := range p.storedInstances() {
		p.inst[in.UID] = in
	}
	return nil
}

// restoreAll brings every stored instance back after a restart.
func (p *Pool) restoreAll() {
	for _, in := range p.storedInstances() {
		p.mu.Lock()
		cur, ok := p.inst[in.UID]
		if ok && cur.front != nil {
			p.mu.Unlock()
			continue
		}
		p.inst[in.UID] = in
		ok = p.bindLocked(in)
		p.mu.Unlock()
		okEv := map[string]any{"uid": in.UID, "attempt": 0, "ok": ok, "degraded": !ok, "delay": 0}
		p.events.Emit("recovery", okEv)
	}
}

// register returns an existing instance or creates one, waiting for readiness.
func (p *Pool) register(uid, country, proxy string) (*Instance, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if in, ok := p.inst[uid]; ok && in.front != nil {
		return in, nil
	}
	if stored := p.storedInstance(uid); stored != nil {
		p.inst[uid] = stored
		if p.bindLocked(stored); stored.front == nil {
			// Kept, degraded, unlike a failed first register: the client
			// keeps its port and its next register retries the bind.
			return nil, fmt.Errorf("public port %d unavailable", stored.PublicPort)
		}
		return stored, nil
	}
	in := &Instance{UID: uid, CreatedAt: now(),
		PublicPort:   p.nextPortLocked("public_port", p.opt.PublicBase),
		InternalPort: p.nextPortLocked("internal_port", p.opt.InternalBase),
		Country:      country, Proxy: proxy}
	in.Tokens = p.allocateLocked(uid, tokensPerInstance)
	if err := p.putStored(in); err != nil {
		return nil, err
	}
	p.inst[uid] = in
	if p.bindLocked(in); in.front == nil {
		// No front means another process owns the port; handing it out would
		// send the client there (Python raises from front.start()).
		delete(p.inst, uid)
		p.releaseLocked(in.Tokens)
		_ = p.db.Do(func(conn *sql.DB) error {
			_, err := conn.Exec("DELETE FROM instances WHERE uid=?", uid)
			return err
		})
		return nil, fmt.Errorf("public port %d unavailable", in.PublicPort)
	}
	return in, nil
}

func (p *Pool) delete(uid string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	in, ok := p.inst[uid]
	if !ok {
		in = p.storedInstance(uid)
	}
	if in == nil {
		return false
	}
	p.stopLocked(in)
	p.releaseLocked(in.Tokens)
	_ = p.db.Do(func(conn *sql.DB) error {
		_, err := conn.Exec("DELETE FROM instances WHERE uid=?", uid)
		return err
	})
	delete(p.inst, uid)
	delete(p.backoff, uid)
	_ = os.Remove(p.poolFile(uid))
	return true
}

// rotate repoints the upstream; the front keeps its public port and target
// closure, so no relay is dropped.
func (p *Pool) rotate(uid, country, proxy string) (*Instance, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	in, ok := p.inst[uid]
	if !ok {
		return nil, false
	}
	in.Country, in.Proxy = country, proxy
	old, oldPort, oldWhy := in.backend, in.InternalPort, in.Why
	in.InternalPort = p.nextPortLocked("internal_port", p.opt.InternalBase)
	if !p.spawnLocked(in, in.Tokens, "rotate_upstream") {
		// Keep serving on the old backend, as Python does when the
		// replacement does not come up.
		if in.backend != old {
			in.backend.Stop(retireStop)
		}
		in.backend, in.InternalPort, in.Why = old, oldPort, oldWhy
		return in, false
	}
	go p.retire(in, old)
	in.RotatedAt = now()
	_ = p.putStored(in)
	return in, true
}

// retire stops a replaced backend: at once when no tunnel still rides it,
// else after swapDrain (Python retire_backend). Close stops pending ones.
func (p *Pool) retire(in *Instance, old *supervise.Proc) {
	if old == nil {
		return
	}
	p.mu.Lock()
	p.retiring = append(p.retiring, old)
	busy := in.front != nil && in.front.RelayCount() > 0
	p.mu.Unlock()
	if busy {
		select {
		case <-time.After(swapDrain):
		case <-old.Done():
		}
	}
	old.Stop(retireStop)
	p.mu.Lock()
	for i, x := range p.retiring {
		if x == old {
			p.retiring = append(p.retiring[:i], p.retiring[i+1:]...)
			break
		}
	}
	p.mu.Unlock()
}

// bindLocked starts the front and a backend. Caller holds p.mu.
func (p *Pool) bindLocked(in *Instance) bool {
	fr := &front.Server{Bind: p.opt.BindHost, Port: in.PublicPort, Log: p.events,
		Every: time.Minute}
	if err := fr.Start(func() (front.Target, error) {
		addr := p.targetAddr(in)
		return front.Target{Addr: addr, UID: in.UID, Backend: addr}, nil
	}); err != nil {
		return false
	}
	in.front = fr
	return p.spawnLocked(in, in.Tokens, "create")
}

// startLocked launches the backend process and returns without waiting for
// it. Caller holds p.mu.
func (p *Pool) startLocked(in *Instance, tokens []string, why string) bool {
	poolFile := p.writePoolFile(in.UID, tokens)
	logPath := filepath.Join(p.opt.PoolDir, "logs", safeName(in.UID)+".log")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return false
	}
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return false
	}
	bin := p.opt.FoxyBin
	args := []string{
		"--session-token", poolFile,
		"--listen", p.backendAddr(in),
		"--status-file", filepath.Join(p.opt.PoolDir, safeName(in.UID)+".status.json")}
	if in.Proxy != "" {
		args = append(args, "--proxy", in.Proxy)
	} else if in.Country != "" {
		args = append(args, "--country", in.Country)
	}
	if p.opt.GoBackend {
		self, err := os.Executable()
		if err != nil {
			self = os.Args[0]
		}
		bin = self
		args = append([]string{"foxy-backend"}, args...)
	}
	proc, err := supervise.Start(supervise.Spec{Name: in.UID,
		Args: append([]string{bin}, args...), Log: logFile,
		Env: append(os.Environ(), "PPC_UID="+in.UID)})
	if err != nil {
		logFile.Close()
		return false
	}
	go func() { _ = proc.Wait() }()
	in.Why = why
	in.backend = proc
	p.events.Emit("spawn", map[string]any{"uid": in.UID, "why": why,
		"pid": proc.PID(), "port": in.InternalPort})
	return true
}

// spawnLocked is startLocked plus the readiness wait; a parked instance comes
// back only once its backend answers. Caller holds p.mu.
func (p *Pool) spawnLocked(in *Instance, tokens []string, why string) bool {
	if !p.startLocked(in, tokens, why) || !p.waitReady(in, in.backend) {
		return false
	}
	in.parked = false
	return true
}

// waitReady polls the backend port until it accepts, or the child dies.
func (p *Pool) waitReady(in *Instance, proc *supervise.Proc) bool {
	deadline := time.Now().Add(p.opt.ReadyTimeout)
	for time.Now().Before(deadline) {
		select {
		case <-proc.Done():
			return false
		case <-time.After(200 * time.Millisecond):
		}
		c, err := net.DialTimeout("tcp", p.backendAddr(in), time.Second)
		if err == nil {
			c.Close()
			return true
		}
	}
	return false
}

// backoffSteps spaces consecutive failed starts, in seconds.
var backoffSteps = [...]int{15, 60, 180, 300}

// targetAddr resolves the backend for one accepted connection, restarting a
// parked instance first.
func (p *Pool) targetAddr(in *Instance) string {
	p.mu.Lock()
	parked := in.parked
	p.mu.Unlock()
	if parked {
		p.wake(in)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if in.parked {
		return ""
	}
	return p.backendAddr(in)
}

// wake restarts a parked backend for an arriving connection. The instance's
// wake lock lets one caller start it while the others wait, so p.mu stays
// free while foxyvpn comes up.
func (p *Pool) wake(in *Instance) bool {
	in.wake.Lock()
	defer in.wake.Unlock()
	p.mu.Lock()
	if !in.parked {
		up := in.backend != nil
		p.mu.Unlock()
		return up
	}
	if time.Now().Before(in.wakeAt) {
		p.mu.Unlock()
		return false
	}
	started := p.startLocked(in, append([]string(nil), in.Tokens...), "wake")
	proc := in.backend
	p.mu.Unlock()
	if !started {
		return false
	}
	ok := p.waitReady(in, proc)
	p.mu.Lock()
	stale, delay := false, 0
	if ok {
		in.wakeFails = 0
		if in.backend == proc {
			in.parked = false
		}
	} else if in.backend == proc {
		// Back to parked: a failed start never leaves a half-up instance.
		in.parked, in.backend = true, nil
		stale = true
		in.wakeFails++
		delay = backoffSteps[min(in.wakeFails-1, 3)]
		in.wakeAt = time.Now().Add(time.Duration(delay) * time.Second)
	}
	attempt := in.wakeFails
	p.mu.Unlock()
	if stale {
		proc.Stop(retireStop)
	}
	p.events.Emit("recovery", map[string]any{"uid": in.UID, "attempt": attempt, "ok": ok,
		"degraded": !ok, "delay": delay})
	return ok
}

// parkIdle stops the backend of every instance whose port saw no client for
// IdleTTL. The public port stays bound, so the next connection wakes it.
func (p *Pool) parkIdle() {
	if p.opt.IdleTTL <= 0 {
		return
	}
	var procs []*supervise.Proc
	p.mu.Lock()
	for _, in := range p.inst {
		if in.parked || in.backend == nil || in.front == nil || in.front.IdleFor() < p.opt.IdleTTL {
			continue
		}
		in.front.KillIdle(p.opt.IdleTTL, p.opt.IdleTTL)
		if in.front.RelayCount() != 0 {
			continue
		}
		in.parked = true
		procs = append(procs, in.backend)
		in.backend = nil
		p.events.Emit("park", map[string]any{"uid": in.UID, "pid": procs[len(procs)-1].PID()})
	}
	p.mu.Unlock()
	for _, proc := range procs {
		proc.Stop(retireStop)
	}
}

func (p *Pool) recoverOnce() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for uid, in := range p.inst {
		if in.backend == nil {
			continue
		}
		select {
		case <-in.backend.Done():
			p.events.Emit("exit", map[string]any{"uid": uid, "why": in.Why,
				"pid": in.backend.PID(), "code": in.backend.ExitCode(),
				"ran_s": int64(in.backend.RanSeconds())})
			attempt := p.backoff[uid] + 1
			p.backoff[uid] = attempt
			delay := backoffSteps[min(attempt-1, 3)]
			p.events.Emit("recovery", map[string]any{"uid": uid, "attempt": attempt,
				"ok": false, "degraded": attempt > 3, "delay": delay})
			go p.respawn(uid, time.Duration(delay)*time.Second)
			in.backend = nil
		default:
		}
	}
}

func (p *Pool) respawn(uid string, delay time.Duration) {
	select {
	case <-p.closed:
		return
	case <-time.After(delay):
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	in, ok := p.inst[uid]
	if !ok {
		return
	}
	in.InternalPort = p.nextPortLocked("internal_port", p.opt.InternalBase)
	if !p.spawnLocked(in, in.Tokens, "recovery") {
		return
	}
	p.backoff[uid] = 0
	p.events.Emit("recovery", map[string]any{"uid": uid, "attempt": 0, "ok": true,
		"degraded": false, "delay": 0})
}

// ---- store ----

func (p *Pool) accounts() []Account {
	var out []Account
	_ = p.db.Do(func(conn *sql.DB) error {
		rows, err := conn.Query("SELECT token,email,uid,quota_max,quota_left,state,assigned_to,quota_reset FROM accounts")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a Account
			if err := rows.Scan(&a.Token, &a.Email, &a.UID, &a.QuotaMax,
				&a.QuotaLeft, &a.State, &a.Assigned, &a.QuotaReset); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out
}

// refreshAccounts picks up tokens that appeared in the pool file since the
// last scan, with email, uid and quota from the auth-dir record.
func (p *Pool) refreshAccounts() int {
	known := map[string]bool{}
	for _, a := range p.accounts() {
		known[a.Token] = true
	}
	metadata := p.readMetadata()
	added := 0
	for _, token := range p.readPool() {
		if known[token] {
			continue
		}
		rec := metadata[token]
		quota, _ := rec["quota"].(map[string]any)
		err := p.db.Do(func(conn *sql.DB) error {
			_, err := conn.Exec(`INSERT INTO accounts(token,email,uid,quota_max,quota_left,quota_reset,state,assigned_to)
				VALUES(?,?,?,?,?,?,?,?)
				ON CONFLICT(token) DO UPDATE SET email=excluded.email, uid=excluded.uid`,
				token, metaStr(rec, "email"), metaStr(rec, "uid"), metaNum(quota, "x-quota-limit"),
				metaNum(quota, "x-quota-remaining"), metaStr(quota, "x-quota-reset"), "free", "")
			return err
		})
		if err == nil {
			added++
		}
	}
	if added > 0 {
		log.Printf("pool grew: %d new account(s), %d total", added, len(known)+added)
	}
	return added
}

// readPool lists the tokens in the pool file, one per line, comments aside.
func (p *Pool) readPool() []string {
	data, err := os.ReadFile(p.opt.Pool)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

// readMetadata maps session token to its auth-dir JSON record.
func (p *Pool) readMetadata() map[string]map[string]any {
	out := map[string]map[string]any{}
	names, err := os.ReadDir(p.opt.AuthDir)
	if err != nil {
		return out
	}
	for _, name := range names {
		if !strings.HasSuffix(name.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(p.opt.AuthDir, name.Name()))
		var rec map[string]any
		if err != nil || json.Unmarshal(data, &rec) != nil {
			continue
		}
		if token, _ := rec["session_token"].(string); strings.TrimSpace(token) != "" {
			out[strings.TrimSpace(token)] = rec
		}
	}
	return out
}

func metaStr(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

// metaNum reads an int field from a JSON number or digit string; anything
// else counts as zero, like int(x or 0) on the values the registrar writes.
func metaNum(m map[string]any, key string) int64 {
	switch v := m[key].(type) {
	case float64:
		return int64(v)
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		return n
	}
	return 0
}

// serverList is the Remote Settings country list, cached like the wrapper
// caches it; a failed refresh keeps serving the previous list.
func (p *Pool) serverList(ctx context.Context) (map[string]foxyclient.ServerListEntry, error) {
	p.serversMu.Lock()
	defer p.serversMu.Unlock()
	if p.servers != nil && time.Since(p.serversAt) < serverListMaxAge {
		return p.servers, nil
	}
	fetch := p.opt.FetchServers
	if fetch == nil {
		fetch = foxyclient.FetchServerList
	}
	list, err := fetch(ctx)
	if err != nil {
		if p.servers != nil {
			return p.servers, nil
		}
		return nil, err
	}
	p.servers, p.serversAt = list, time.Now()
	return list, nil
}

// countryNames is code -> name of the cached server list.
func (p *Pool) countryNames() map[string]string {
	p.serversMu.Lock()
	defer p.serversMu.Unlock()
	names := make(map[string]string, len(p.servers))
	for code, entry := range p.servers {
		names[code] = entry.Name
	}
	return names
}

func (p *Pool) allocateLocked(uid string, count int) []string {
	var free []Account
	for _, a := range p.accounts() {
		if a.State == "free" && (a.QuotaLeft > 0 || a.QuotaMax == 0) {
			free = append(free, a)
		}
	}
	sort.Slice(free, func(i, j int) bool {
		if free[i].QuotaLeft != free[j].QuotaLeft {
			return free[i].QuotaLeft > free[j].QuotaLeft
		}
		return free[i].Email < free[j].Email
	})
	if len(free) > count {
		free = free[:count]
	}
	tokens := make([]string, 0, len(free))
	for _, a := range free {
		p.setState(a.Token, "assigned", uid)
		tokens = append(tokens, a.Token)
	}
	return tokens
}

func (p *Pool) releaseLocked(tokens []string) {
	for _, t := range tokens {
		p.setState(t, "free", "")
	}
}

func (p *Pool) setState(token, state, assigned string) {
	_ = p.db.Do(func(conn *sql.DB) error {
		_, err := conn.Exec("UPDATE accounts SET state=?,assigned_to=? WHERE token=?",
			state, assigned, token)
		return err
	})
}

func (p *Pool) storedInstance(uid string) *Instance {
	var in Instance
	var tokens string
	err := p.db.Do(func(conn *sql.DB) error {
		return conn.QueryRow("SELECT uid,public_port,internal_port,country,proxy,tokens,created_at,rotated_at FROM instances WHERE uid=?",
			uid).Scan(&in.UID, &in.PublicPort, &in.InternalPort, &in.Country,
			&in.Proxy, &tokens, &in.CreatedAt, &in.RotatedAt)
	})
	if err != nil {
		return nil
	}
	_ = json.Unmarshal([]byte(tokens), &in.Tokens)
	return &in
}

func (p *Pool) storedInstances() []*Instance {
	var out []*Instance
	_ = p.db.Do(func(conn *sql.DB) error {
		rows, err := conn.Query("SELECT uid,public_port,internal_port,country,proxy,tokens,created_at,rotated_at FROM instances")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var in Instance
			var tokens string
			if err := rows.Scan(&in.UID, &in.PublicPort, &in.InternalPort, &in.Country,
				&in.Proxy, &tokens, &in.CreatedAt, &in.RotatedAt); err != nil {
				return err
			}
			_ = json.Unmarshal([]byte(tokens), &in.Tokens)
			out = append(out, &in)
		}
		return rows.Err()
	})
	return out
}

func (p *Pool) putStored(in *Instance) error {
	tokens, err := json.Marshal(in.Tokens)
	if err != nil {
		return err
	}
	return p.db.Do(func(conn *sql.DB) error {
		_, err := conn.Exec(`INSERT INTO instances(uid,public_port,internal_port,country,proxy,tokens,created_at,rotated_at)
			VALUES(?,?,?,?,?,?,?,?)
			ON CONFLICT(uid) DO UPDATE SET internal_port=excluded.internal_port,
			country=excluded.country,proxy=excluded.proxy,tokens=excluded.tokens,rotated_at=excluded.rotated_at`,
			in.UID, in.PublicPort, in.InternalPort, in.Country, in.Proxy,
			string(tokens), in.CreatedAt, in.RotatedAt)
		return err
	})
}

func (p *Pool) nextPortLocked(key string, base int) int {
	port, err := p.ports.Allocate(key, base)
	if err != nil {
		return base
	}
	return port
}

func (p *Pool) poolFile(uid string) string {
	return filepath.Join(p.opt.PoolDir, safeName(uid)+".txt")
}

func (p *Pool) writePoolFile(uid string, tokens []string) string {
	path := p.poolFile(uid)
	// foxyvpn dies when the first token fails the FxA exchange, so put
	// probe-verified tokens (quota known) ahead of never-probed ones.
	probed := map[string]bool{}
	for _, a := range p.accounts() {
		if a.QuotaMax > 0 || a.QuotaReset != "" {
			probed[a.Token] = true
		}
	}
	ordered := append([]string(nil), tokens...)
	sort.SliceStable(ordered, func(i, j int) bool { return probed[ordered[i]] && !probed[ordered[j]] })
	var b strings.Builder
	for _, t := range ordered {
		b.WriteString(t)
		b.WriteString("\n")
	}
	_ = os.WriteFile(path, []byte(b.String()), 0o600)
	return path
}

// ---- JSON views ----

func (p *Pool) instanceJSON(in *Instance) map[string]any {
	out := map[string]any{
		"uid": in.UID, "port": in.PublicPort,
		"proxy":      fmt.Sprintf("socks5://%s:%d", p.opt.BindHost, in.PublicPort),
		"country":    in.Country,
		"upstream":   in.Proxy,
		"accounts":   len(in.Tokens),
		"created_at": in.CreatedAt, "rotated_at": in.RotatedAt,
		"backend_alive": in.backend != nil,
	}
	if in.parked {
		out["parked"] = true
	}
	return out
}

func (p *Pool) subscription(uid string) string {
	var list []*Instance
	if uid != "" {
		if in, ok := p.inst[uid]; ok {
			list = []*Instance{in}
		}
	} else {
		for _, in := range p.inst {
			list = append(list, in)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].UID < list[j].UID })
	var b strings.Builder
	b.WriteString("proxies:\n")
	for _, in := range list {
		fmt.Fprintf(&b, "  - name: \"foxyvpn-%s\"\n", in.UID)
		b.WriteString("    type: socks5\n")
		fmt.Fprintf(&b, "    server: %s\n", p.opt.BindHost)
		fmt.Fprintf(&b, "    port: %d\n", in.PublicPort)
		b.WriteString("    udp: false\n")
	}
	b.WriteString("proxy-groups:\n  - name: foxyvpn\n    type: select\n    proxies:\n")
	for _, in := range list {
		fmt.Fprintf(&b, "      - \"foxyvpn-%s\"\n", in.UID)
	}
	b.WriteString("rules:\n  - MATCH,foxyvpn\n")
	return b.String()
}

func (p *Pool) status() map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	accounts := p.accounts()
	counts := map[string]int{}
	var quota int64
	for _, a := range accounts {
		counts[a.State]++
		quota += a.QuotaLeft
	}
	list := make([]any, 0, len(p.inst))
	for _, in := range p.inst {
		list = append(list, p.instanceJSON(in))
	}
	return map[string]any{"instances": list, "accounts": map[string]any{
		"total": len(accounts), "free": counts["free"], "assigned": counts["assigned"],
		"dead": counts["dead"], "quarantined": counts["quarantined"],
		"quota_left_bytes": quota}}
}

func (p *Pool) uiState() map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	counts := map[string]int{}
	for _, a := range p.accounts() {
		counts[a.State]++
	}
	list := make([]any, 0, len(p.inst))
	for _, in := range p.inst {
		item := p.instanceJSON(in)
		if in.front != nil {
			acc, _ := in.front.Stats()
			item["relays"] = acc
		}
		if !in.parked {
			st := p.statusFile(in)
			item["accepting"] = st["accepting"]
			item["reason"] = st["reason"]
			item["seconds_until_expiry"] = st["seconds_until_expiry"]
		}
		list = append(list, item)
	}
	return map[string]any{"host": p.opt.BindHost, "instances": list,
		"countries": p.countryNames(), "accounts": map[string]int{
			"free": counts["free"], "assigned": counts["assigned"],
			"dead": counts["dead"], "quarantined": counts["quarantined"]}}
}

func (p *Pool) statusFile(in *Instance) map[string]any {
	data, err := os.ReadFile(filepath.Join(p.opt.PoolDir, safeName(in.UID)+".status.json"))
	if err != nil {
		return map[string]any{}
	}
	out := map[string]any{}
	_ = json.Unmarshal(data, &out)
	return out
}

// ---- HTTP ----

func (p *Pool) route(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if p.opt.UIToken != "" {
		prefix := "/" + p.opt.UIToken
		if path == prefix {
			http.Redirect(w, r, prefix+"/", http.StatusFound)
			return
		}
		if strings.HasPrefix(path, prefix+"/") {
			path = strings.TrimPrefix(path, prefix)
		}
	}
	q := r.URL.Query()
	switch path {
	case "/":
		if p.opt.UIToken != "" {
			p.text(w, 404, "not found\n")
			return
		}
		p.html(w, uiHTML)
	case "/ui-state":
		// Refresh the country list as the wrapper's ui_state does; a failed
		// fetch leaves the previous list in place.
		_, _ = p.serverList(r.Context())
		p.sendJSON(w, 200, p.uiState())
	case "/register":
		uid := q.Get("uid")
		if uid == "" {
			p.text(w, 400, "uid is required\n")
			return
		}
		in, err := p.register(uid, q.Get("country"), q.Get("proxy"))
		if err != nil {
			p.text(w, 500, err.Error()+"\n")
			return
		}
		p.sendJSON(w, 200, p.instanceJSON(in))
	case "/delete":
		ok := p.delete(q.Get("uid"))
		code := 200
		if !ok {
			code = 404
		}
		p.sendJSON(w, code, map[string]bool{"deleted": ok})
	case "/sub":
		w.Header().Set("Content-Type", "text/yaml")
		w.Write([]byte(p.subscription(q.Get("uid"))))
	case "/list-servers":
		list, err := p.serverList(r.Context())
		if err != nil {
			p.text(w, 500, fmt.Sprintf("%v\n", err))
			return
		}
		p.sendJSON(w, 200, list)
	case "/status":
		p.sendJSON(w, 200, p.status())
	case "/country":
		country, proxy := q.Get("country"), q.Get("proxy")
		if country != "" && proxy != "" {
			p.text(w, 400, "country and proxy are mutually exclusive\n")
			return
		}
		in, ok := p.rotate(q.Get("uid"), country, proxy)
		if !ok {
			p.text(w, 404, "no such client\n")
			return
		}
		p.sendJSON(w, 200, p.instanceJSON(in))
	default:
		p.text(w, 404, "not found\n")
	}
}

func (p *Pool) text(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	w.Write([]byte(body))
}

func (p *Pool) html(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write([]byte(body))
}

func (p *Pool) sendJSON(w http.ResponseWriter, code int, v any) {
	body, err := jsonw.Marshal(v)
	if err != nil {
		p.text(w, 500, err.Error()+"\n")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	w.Write(body)
}

// ---- quota probe and token rotation ----

func (p *Pool) setAccountQuota(token string, q foxyclient.Quota) {
	_ = p.db.Do(func(conn *sql.DB) error {
		_, err := conn.Exec("UPDATE accounts SET quota_max=?,quota_left=?,quota_reset=? WHERE token=?",
			q.Max, q.Left, q.Reset, token)
		return err
	})
}

// networkProbe is the production probe: fresh OAuth, Guardian quota headers,
// two-strike death on a revoked session or a rejected access token.
func (p *Pool) networkProbe(token string) (ProbeResult, error) {
	for attempt := 0; attempt < 2; attempt++ {
		access, err := p.client.OAuth(token)
		if err != nil {
			var apiErr *foxyclient.APIError
			if errors.As(err, &apiErr) && apiErr.Errno == 110 {
				if attempt == 0 {
					time.Sleep(1500 * time.Millisecond)
					continue
				}
				return ProbeResult{Dead: true}, nil
			}
			if attempt == 0 {
				time.Sleep(time.Second)
				continue
			}
			return ProbeResult{}, err
		}
		q, err := p.client.FetchQuota(access)
		if err != nil {
			if errors.Is(err, foxyclient.ErrRejected) {
				if attempt == 0 {
					_ = p.client.Activate(access)
					continue
				}
				return ProbeResult{Dead: true}, nil
			}
			if attempt == 0 {
				time.Sleep(time.Second)
				continue
			}
			return ProbeResult{}, err
		}
		return ProbeResult{Quota: q}, nil
	}
	return ProbeResult{}, errors.New("probe: unreachable")
}

// probeAll refreshes quota for every non-quarantined account, then sweeps dead
// tokens into quarantine so later cycles skip them.
func (p *Pool) probeAll() {
	accounts := p.accounts()
	work := make(chan Account)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, dead, failed := 0, 0, 0
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for a := range work {
				if a.State == "quarantined" {
					continue
				}
				res, err := p.opt.Probe(a.Token)
				mu.Lock()
				switch {
				case err != nil:
					failed++
				case res.Dead:
					dead++
					p.setState(a.Token, "dead", "")
				default:
					ok++
					p.setAccountQuota(a.Token, res.Quota)
				}
				mu.Unlock()
			}
		}()
	}
	for _, a := range accounts {
		work <- a
	}
	close(work)
	wg.Wait()
	swept := p.quarantineDead()
	p.events.Emit("probe_cycle", map[string]any{"n": len(accounts), "ok": ok,
		"dead": dead, "failed": failed, "quarantined": swept})
}

func (p *Pool) quarantineDead() int {
	var n int
	_ = p.db.Do(func(conn *sql.DB) error {
		res, err := conn.Exec("UPDATE accounts SET state='quarantined', assigned_to='' WHERE state='dead'")
		if err != nil {
			return err
		}
		affected, _ := res.RowsAffected()
		n = int(affected)
		return nil
	})
	return n
}

func (p *Pool) accountMap() map[string]Account {
	out := map[string]Account{}
	for _, a := range p.accounts() {
		out[a.Token] = a
	}
	return out
}

func serves(a Account, token, uid string) bool {
	return a.Token == token && a.State == "assigned" && a.Assigned == uid
}

// rotationCheck swaps tokens when an instance has no live token or when even
// its healthiest token is under the quota fraction.
func (p *Pool) rotationCheck() {
	p.mu.Lock()
	defer p.mu.Unlock()
	accounts := p.accountMap()
	for _, in := range p.inst {
		if len(in.Tokens) == 0 {
			continue
		}
		alive := false
		var best, limit int64
		for _, t := range in.Tokens {
			a := accounts[t]
			if serves(a, t, in.UID) {
				alive = true
			}
			if a.QuotaLeft > best {
				best = a.QuotaLeft
			}
			if a.QuotaMax > limit {
				limit = a.QuotaMax
			}
		}
		if !alive || (limit > 0 && float64(best) < float64(limit)*p.opt.RotateFrac) {
			p.rotateTokensLocked(in)
		}
	}
}

// healCheck replaces only the dead members of a mixed set, with a per-uid
// cooldown so a failing backend cannot churn tokens.
func (p *Pool) healCheck() {
	p.mu.Lock()
	defer p.mu.Unlock()
	accounts := p.accountMap()
	for _, in := range p.inst {
		if time.Since(p.healAt[in.UID]) < 5*time.Minute {
			continue
		}
		var dead, alive []string
		for _, t := range in.Tokens {
			if serves(accounts[t], t, in.UID) {
				alive = append(alive, t)
			} else {
				dead = append(dead, t)
			}
		}
		if len(dead) == 0 || len(alive) == 0 {
			continue
		}
		fresh := p.allocateLocked(in.UID, len(dead))
		if len(fresh) == 0 {
			continue
		}
		p.healAt[in.UID] = time.Now()
		tokens := append(append([]string(nil), alive...), fresh...)
		if !p.swapTokensLocked(in, tokens) {
			p.releaseLocked(fresh)
		}
	}
}

func (p *Pool) rotateTokensLocked(in *Instance) bool {
	fresh := p.allocateLocked(in.UID, tokensPerInstance)
	if len(fresh) == 0 {
		return false
	}
	old := in.Tokens
	if !p.swapTokensLocked(in, fresh) {
		p.releaseLocked(fresh)
		return false
	}
	p.releaseLocked(old)
	return true
}

func (p *Pool) swapTokensLocked(in *Instance, tokens []string) bool {
	old, oldPort, oldWhy := in.backend, in.InternalPort, in.Why
	oldTokens := in.Tokens
	in.InternalPort = p.nextPortLocked("internal_port", p.opt.InternalBase)
	in.Tokens = tokens
	if !p.spawnLocked(in, tokens, "rotate_tokens") {
		if in.backend != old {
			in.backend.Stop(retireStop)
		}
		in.backend, in.InternalPort, in.Tokens, in.Why = old, oldPort, oldTokens, oldWhy
		return false
	}
	go p.retire(in, old)
	in.RotatedAt = now()
	_ = p.putStored(in)
	return true
}

// ---- helpers ----

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9_.-]`)

func safeName(s string) string { return unsafeName.ReplaceAllString(s, "_") }

func now() float64 { return float64(time.Now().UnixNano()) / 1e9 }

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// DetectBindHost picks the tailnet IPv4 when present, else the first
// non-loopback IPv4, matching the Python default; empty means none found.
func DetectBindHost() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var fallback string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ip, _, err := net.ParseCIDR(a.String())
			if err != nil || ip.To4() == nil {
				continue
			}
			v4 := ip.To4()
			if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
				return v4.String()
			}
			if fallback == "" {
				fallback = v4.String()
			}
		}
	}
	return fallback
}
