package urn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type jwtCacheEntry struct {
	jwt string
	exp float64
}

type locationsCacheEntry struct {
	at  time.Time
	loc []location
}

type providersCacheEntry struct {
	at  time.Time
	val []provider
}

type manager struct {
	opts Options
	st   *urnStore
	api  *apiClient
	logf func(format string, args ...any)
	now  func() time.Time

	rngMu sync.Mutex
	rng   *rand.Rand

	mu        sync.Mutex
	instances []*Instance
	index     map[string]*Instance
	uidLocks  map[string]*sync.Mutex

	jwtMu sync.Mutex
	jwts  map[string]jwtCacheEntry

	cacheMu    sync.Mutex
	locationsN *locationsCacheEntry
	providersN map[string]*providersCacheEntry

	recentMu    sync.Mutex
	recentPicks *ring
	recentIPs   *ring

	rotateMu sync.Mutex

	marker string
}

func newManager(opts Options, st *urnStore) *manager {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	logf := opts.Logf
	if logf == nil {
		logf = func(format string, args ...any) {
			fmt.Printf("[%s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
		}
	}
	src := opts.Rand
	if src == nil {
		src = rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 0x9e3779b97f4a7c15))
	}
	m := &manager{
		opts:        opts,
		st:          st,
		api:         newAPIClient(opts.APIURL, opts.HTTPClient),
		logf:        logf,
		now:         now,
		rng:         src,
		index:       map[string]*Instance{},
		uidLocks:    map[string]*sync.Mutex{},
		jwts:        map[string]jwtCacheEntry{},
		providersN:  map[string]*providersCacheEntry{},
		recentPicks: newRing(pickMemory),
		recentIPs:   newRing(pickMemory),
		marker:      filepath.Clean(opts.DB),
	}
	if opts.Sleep != nil {
		m.api.sleep = opts.Sleep
	}
	return m
}

func (m *manager) nowFloat() float64 {
	return float64(m.now().UnixNano()) / 1e9
}

func (m *manager) sleep(d time.Duration) {
	if m.opts.Sleep != nil {
		m.opts.Sleep(d)
		return
	}
	time.Sleep(d)
}

// randFloat, randIntN and shuffleSlice keep the shared generator safe across
// HTTP handlers, the poll loop and the provider warmer.
func (m *manager) randFloat() float64 {
	m.rngMu.Lock()
	defer m.rngMu.Unlock()
	return m.rng.Float64()
}

func (m *manager) randIntN(n int) int {
	if n <= 0 {
		return 0
	}
	m.rngMu.Lock()
	defer m.rngMu.Unlock()
	return m.rng.IntN(n)
}

func (m *manager) shuffleSlice(n int, swap func(i, j int)) {
	m.rngMu.Lock()
	defer m.rngMu.Unlock()
	m.rng.Shuffle(n, swap)
}

func (m *manager) weightedChoice(weights []float64) int {
	total := 0.0
	for _, w := range weights {
		total += w
	}
	if total <= 0 {
		return len(weights) - 1
	}
	x := m.randFloat() * total
	for i, w := range weights {
		x -= w
		if x <= 0 {
			return i
		}
	}
	return len(weights) - 1
}

// ring is a bounded, insertion-ordered set: the live wrapper's deque(maxlen).
type ring struct {
	items []string
	max   int
}

func newRing(max int) *ring { return &ring{max: max} }

func (r *ring) add(v string) {
	if r == nil || r.max <= 0 {
		return
	}
	if len(r.items) == r.max {
		copy(r.items, r.items[1:])
		r.items[r.max-1] = v
		return
	}
	r.items = append(r.items, v)
}

func (r *ring) contains(v string) bool {
	if r == nil {
		return false
	}
	for _, item := range r.items {
		if item == v {
			return true
		}
	}
	return false
}

func (m *manager) lockUID(uid string) func() {
	m.mu.Lock()
	l := m.uidLocks[uid]
	if l == nil {
		l = &sync.Mutex{}
		m.uidLocks[uid] = l
	}
	m.mu.Unlock()
	l.Lock()
	return l.Unlock
}

func (m *manager) getInstance(uid string) *Instance {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.index[uid]
}

func (m *manager) addInstance(inst *Instance) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.index[inst.UID]; ok {
		return
	}
	m.index[inst.UID] = inst
	m.instances = append(m.instances, inst)
}

func (m *manager) removeInstance(uid string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.index, uid)
	for i, inst := range m.instances {
		if inst.UID == uid {
			m.instances = append(m.instances[:i], m.instances[i+1:]...)
			break
		}
	}
}

func (m *manager) instanceUIDs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.instances))
	for _, inst := range m.instances {
		out = append(out, inst.UID)
	}
	return out
}

// ---- accounts -------------------------------------------------------------

func (m *manager) readPool() []string {
	raw, err := os.ReadFile(m.opts.Pool)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, strings.TrimSpace(line))
	}
	return out
}

type authRecord struct {
	Seedphrase  string `json:"seedphrase"`
	NetworkID   string `json:"network_id"`
	NetworkName string `json:"network_name"`
}

func (m *manager) readMetadata() map[string]authRecord {
	out := map[string]authRecord{}
	entries, err := os.ReadDir(m.opts.AuthDir)
	if err != nil {
		return out
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(m.opts.AuthDir, name))
		if err != nil {
			continue
		}
		var rec authRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			continue
		}
		token := strings.TrimSpace(rec.Seedphrase)
		if token != "" {
			out[token] = rec
		}
	}
	return out
}

// refreshAccounts picks up seedphrases that appeared in the pool since the
// last scan. Existing rows keep their quota and state; only metadata updates.
func (m *manager) refreshAccounts() (int, error) {
	accounts, err := m.st.accounts()
	if err != nil {
		return 0, err
	}
	known := make(map[string]bool, len(accounts))
	for _, a := range accounts {
		known[a.Token] = true
	}
	metadata := m.readMetadata()
	added := 0
	for _, token := range m.readPool() {
		if known[token] {
			continue
		}
		rec := metadata[token]
		if err := m.st.upsertAccount(Account{
			Token:       token,
			NetworkID:   rec.NetworkID,
			NetworkName: rec.NetworkName,
			State:       "free",
		}); err != nil {
			return added, err
		}
		known[token] = true
		added++
	}
	if added > 0 {
		m.logf("pool grew: %d new account(s), %d total", added, len(accounts)+added)
	}
	return added, nil
}

func (m *manager) rememberJWT(seed, jwt string, exp float64) {
	m.jwtMu.Lock()
	m.jwts[seed] = jwtCacheEntry{jwt: jwt, exp: exp}
	m.jwtMu.Unlock()
}

// login maps every API failure to LoginRejected, like urnpool.py: a refused
// login is indistinguishable from a transport error there.
func (m *manager) login(seed string) (string, error) {
	now := m.nowFloat()
	m.jwtMu.Lock()
	if entry, ok := m.jwts[seed]; ok && entry.exp > now+300 {
		m.jwtMu.Unlock()
		return entry.jwt, nil
	}
	m.jwtMu.Unlock()
	if rec, ok, err := m.st.getJWT(seed); err == nil && ok && rec.ExpiresAt > now+300 {
		m.rememberJWT(seed, rec.ByJWT, rec.ExpiresAt)
		return rec.ByJWT, nil
	}
	jwt, err := m.api.login(context.Background(), seed)
	if err != nil {
		return "", &loginRejected{seed: seed}
	}
	exp := now + 29*86400
	m.rememberJWT(seed, jwt, exp)
	_ = m.st.putJWT(seed, jwtRecord{ByJWT: jwt, ExpiresAt: exp})
	return jwt, nil
}

// cachedJWT is the spawn-path variant: "" when the login API refuses.
func (m *manager) cachedJWT(seed string) string {
	jwt, err := m.login(seed)
	if err != nil {
		return ""
	}
	return jwt
}

func (m *manager) balance(seed string) (int64, int64, string, error) {
	jwt, err := m.login(seed)
	if err != nil {
		return 0, 0, "", err
	}
	return m.api.balance(context.Background(), jwt)
}

func accountLabel(a Account) string {
	if a.NetworkName != "" {
		return a.NetworkName
	}
	if len(a.Token) > 12 {
		return a.Token[:12]
	}
	return a.Token
}

func (m *manager) probeAccount(a Account) {
	for attempt := 1; attempt <= 2; attempt++ {
		quotaMax, quotaLeft, quotaReset, err := m.balance(a.Token)
		if err != nil {
			var rejected *loginRejected
			if errors.As(err, &rejected) {
				_ = m.st.setAccountState(a.Token, "dead", "")
				m.logf("  %s: rejected by URnetwork API", accountLabel(a))
				return
			}
			if attempt == 1 {
				m.sleep(time.Second)
				continue
			}
			m.logf("  %s: quota probe failed: %v", accountLabel(a), err)
			return
		}
		_ = m.st.setAccountQuota(a.Token, quotaMax, quotaLeft, quotaReset)
		return
	}
}

// probeQuota probes assigned accounts plus a rotating sample of free ones;
// probing all 600+ every cycle trips URnetwork's rate limit.
func (m *manager) probeQuota(ctx context.Context) {
	accounts, err := m.st.accounts()
	if err != nil || len(accounts) == 0 {
		return
	}
	var assigned, free []Account
	for _, a := range accounts {
		if a.AssignedTo != "" {
			assigned = append(assigned, a)
		} else {
			free = append(free, a)
		}
	}
	m.shuffleSlice(len(free), func(i, j int) { free[i], free[j] = free[j], free[i] })
	if len(free) > DefaultProbeSample {
		free = free[:DefaultProbeSample]
	}
	batch := append(assigned, free...)
	sem := make(chan struct{}, DefaultProbeConcurrency)
	var wg sync.WaitGroup
	for _, account := range batch {
		wg.Add(1)
		go func(a Account) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			m.probeAccount(a)
		}(account)
	}
	wg.Wait()
}

// allocateTokens hands out the healthiest unassigned accounts. An account with
// unknown quota (quota_max 0) is still eligible.
func (m *manager) allocateTokens(uid string, count int) []string {
	accounts, err := m.st.accounts()
	if err != nil {
		return nil
	}
	var free []Account
	for _, a := range accounts {
		if a.State == "free" && (a.QuotaLeft > 0 || a.QuotaMax == 0) {
			free = append(free, a)
		}
	}
	sort.SliceStable(free, func(i, j int) bool {
		if free[i].QuotaLeft != free[j].QuotaLeft {
			return free[i].QuotaLeft > free[j].QuotaLeft
		}
		return free[i].NetworkName < free[j].NetworkName
	})
	if len(free) > count {
		free = free[:count]
	}
	tokens := make([]string, 0, len(free))
	for _, a := range free {
		_ = m.st.setAccountState(a.Token, "assigned", uid)
		tokens = append(tokens, a.Token)
	}
	return tokens
}

func (m *manager) releaseTokens(tokens []string) {
	accounts, err := m.st.accounts()
	if err != nil {
		return
	}
	byToken := make(map[string]Account, len(accounts))
	for _, a := range accounts {
		byToken[a.Token] = a
	}
	for _, token := range tokens {
		account, ok := byToken[token]
		if !ok {
			continue
		}
		if account.QuotaLeft <= 0 {
			_ = m.st.setAccountState(token, "dead", "")
		} else {
			_ = m.st.setAccountState(token, "free", "")
		}
	}
}

func sameTokenSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]bool{}
	for _, t := range a {
		seen[t] = true
	}
	for _, t := range b {
		if !seen[t] {
			return false
		}
	}
	return true
}

// ---- lifecycle ------------------------------------------------------------

func (m *manager) createInstance(uid, country, proxy string) (*Instance, error) {
	publicPort, err := m.st.nextPort("public_port", m.opts.PublicPortBase)
	if err != nil {
		return nil, err
	}
	internalPort, err := m.st.nextPort("internal_port", m.opts.InternalPortBase)
	if err != nil {
		return nil, err
	}
	inst := &Instance{
		UID:          uid,
		PublicPort:   publicPort,
		InternalPort: internalPort,
		Country:      country,
		Proxy:        proxy,
		CreatedAt:    m.nowFloat(),
	}
	tokens := m.allocateTokens(uid, AccountsPerInstance)
	if len(tokens) < AccountsPerInstance {
		m.logf("  %s: only %d free account(s) available", uid, len(tokens))
	}
	inst.Tokens = tokens
	if err := m.st.putInstance(inst); err != nil {
		return nil, err
	}
	front := m.newFront(inst, publicPort)
	if err := front.start(); err != nil {
		_ = m.st.deleteInstance(uid)
		return nil, err
	}
	inst.front = front
	m.addInstance(inst)
	ok, err := m.swapBackend(inst, tokens, internalPort, true, readyTimeout(), true)
	if err != nil {
		front.close()
		m.removeInstance(uid)
		_ = m.st.deleteInstance(uid)
		return nil, err
	}
	if ok {
		m.logf("  %s: ready on %s:%d (%d accounts)", uid, m.opts.BindHost, publicPort, len(tokens))
	} else {
		m.logf("  %s: urnproxy did not come up on port %d", uid, internalPort)
	}
	return inst, nil
}

func readyTimeout() time.Duration {
	return time.Duration(DefaultBackendReadySecs * float64(time.Second))
}

func burstTimeout() time.Duration {
	return time.Duration(DefaultBurstReadySecs * float64(time.Second))
}

// swapBackend starts a replacement, points the front at it, and retires the
// old one in the background. A spawn failure with account retry re-picks one
// account once; /rotate disables that retry to bound adapter spawns.
func (m *manager) swapBackend(inst *Instance, tokens []string, internalPort int,
	retried bool, ready time.Duration, accountRetry bool) (bool, error) {
	m.mu.Lock()
	old := inst.backend
	front := inst.front
	m.mu.Unlock()

	backend, err := m.spawnBackend(inst, tokens, internalPort)
	if err != nil {
		return false, err
	}
	if !m.waitReady(internalPort, ready, backend) {
		backend.stop(10 * time.Second)
		m.sweepOrphans()
		if !retried && accountRetry {
			fresh := m.allocateTokens(inst.UID, AccountsPerInstance)
			if len(fresh) > 0 && !sameTokenSet(fresh, tokens) {
				m.logf("  %s: spawn failed, retrying with a fresh account", inst.UID)
				next, perr := m.st.nextPort("internal_port", m.opts.InternalPortBase)
				if perr != nil {
					return false, perr
				}
				ok, ierr := m.swapBackend(inst, fresh, next, true, ready, true)
				if ierr != nil {
					return false, ierr
				}
				if ok {
					m.releaseTokens(tokens)
				} else {
					for _, token := range fresh {
						_ = m.st.setAccountState(token, "free", "")
					}
				}
				return ok, nil
			}
		}
		m.logf("  %s: replacement failed to start, keeping the old instance", inst.UID)
		return false, nil
	}

	m.mu.Lock()
	inst.backend = backend
	inst.parked = false
	inst.Tokens = tokens
	inst.InternalPort = internalPort
	inst.RotatedAt = m.nowFloat()
	snapshot := *inst
	m.mu.Unlock()
	if front != nil {
		front.pointAt(net.JoinHostPort("127.0.0.1", strconv.Itoa(internalPort)))
	}
	if err := m.st.putInstance(&snapshot); err != nil {
		return false, err
	}
	go m.retireBackend(front, old)
	return true, nil
}

// retireBackend waits for the old adapter's connections to drain, cutting
// idle ones after their grace, then stops it.
func (m *manager) retireBackend(front *Front, old *backend) {
	if old == nil {
		return
	}
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(old.port))
	deadline := time.Now().Add(DefaultDrainTimeout * time.Second)
	for time.Now().Before(deadline) {
		if !old.alive() {
			break
		}
		if front != nil {
			if front.relayCount(target) == 0 {
				break
			}
			if m.opts.Profile != ProfileRoar {
				front.killIdle(target, durationSeconds(m.opts.KillReqGrace), durationSeconds(m.opts.KillRespGrace))
			}
		}
		time.Sleep(drainPollSeconds * time.Second)
	}
	old.stop(10 * time.Second)
}

// newFront binds an instance's public port; a connection to a parked
// instance wakes its adapter first.
func (m *manager) newFront(inst *Instance, port int) *Front {
	front := newFront(m.opts.BindHost, port, m.opts.Profile != ProfileRoar)
	front.wake = func() string { return m.wake(inst) }
	return front
}

// parkLoop parks the adapter of every instance idle for IdleTTL seconds.
func (m *manager) parkLoop(ctx context.Context) {
	if m.opts.IdleTTL <= 0 {
		return
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.parkIdle()
		}
	}
}

func (m *manager) parkIdle() {
	ttl := durationSeconds(m.opts.IdleTTL)
	for _, uid := range m.instanceUIDs() {
		unlock := m.lockUID(uid)
		if inst := m.getInstance(uid); inst != nil {
			m.parkInstance(inst, ttl)
		}
		unlock()
	}
}

// parkInstance stops an idle adapter and keeps its public port, so the next
// connection wakes it. Stale keep-alives are cut first; a relay still moving
// keeps the adapter up.
func (m *manager) parkInstance(inst *Instance, ttl time.Duration) {
	m.mu.Lock()
	backend, front, parked := inst.backend, inst.front, inst.parked
	m.mu.Unlock()
	if parked || backend == nil || !backend.alive() || front == nil || front.idleFor() < ttl {
		return
	}
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(backend.port))
	front.killIdle(target, ttl, ttl)
	if front.relayCount(target) != 0 {
		return
	}
	m.logf("  %s: idle %s, adapter parked (public port kept)", inst.UID, ttl)
	m.mu.Lock()
	inst.parked, inst.backend = true, nil
	m.mu.Unlock()
	front.pointAt("")
	backend.stop(10 * time.Second)
}

// wake restarts a parked instance's adapter and returns its address; "" while
// it is down. The uid lock lets one connection start it while the others
// wait for the result.
func (m *manager) wake(inst *Instance) string {
	unlock := m.lockUID(inst.UID)
	defer unlock()
	m.mu.Lock()
	parked, backend, wakeAt := inst.parked, inst.backend, inst.wakeAt
	port := inst.InternalPort
	tokens := append([]string(nil), inst.Tokens...)
	m.mu.Unlock()
	if !parked {
		if backend != nil && backend.alive() {
			return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		}
		return ""
	}
	if m.nowFloat() < wakeAt {
		return ""
	}
	m.logf("  %s: waking parked adapter", inst.UID)
	ok, err := m.swapBackend(inst, tokens, port, false, readyTimeout(), true)
	if err != nil || !ok {
		// A failed start must not turn a retrying client into a spawn loop.
		m.mu.Lock()
		inst.wakeAt = m.nowFloat() + defaultWakeBackoffSecs
		m.mu.Unlock()
		return ""
	}
	m.mu.Lock()
	port = inst.InternalPort
	m.mu.Unlock()
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func durationSeconds(seconds float64) time.Duration {
	return time.Duration(seconds * float64(time.Second))
}

var errCountryProxyExclusive = errors.New("country and proxy are mutually exclusive")

func (m *manager) deleteInstance(uid string) (bool, error) {
	inst := m.getInstance(uid)
	if inst == nil {
		row, err := m.st.instance(uid)
		if err != nil {
			return false, err
		}
		inst = row
	}
	if inst == nil {
		return false, nil
	}
	m.mu.Lock()
	front := inst.front
	backend := inst.backend
	tokens := append([]string(nil), inst.Tokens...)
	m.mu.Unlock()
	if front != nil {
		front.close()
	}
	if backend != nil {
		backend.stop(10 * time.Second)
	}
	m.releaseTokens(tokens)
	if err := m.st.deleteInstance(uid); err != nil {
		return false, err
	}
	m.removeInstance(uid)
	m.logf("  %s: deleted, %d account(s) released", uid, len(tokens))
	return true, nil
}

// rotateUpstreamLocked re-points an instance without dropping its public port.
// The caller holds the uid lock.
func (m *manager) rotateUpstreamLocked(inst *Instance, country, proxy string, accountRetry bool) (bool, error) {
	if proxy != "" && country != "" {
		return false, errCountryProxyExclusive
	}
	m.sweepOrphans()
	m.mu.Lock()
	inst.Country = country
	inst.Proxy = proxy
	tokens := append([]string(nil), inst.Tokens...)
	m.mu.Unlock()
	internal, err := m.st.nextPort("internal_port", m.opts.InternalPortBase)
	if err != nil {
		return false, err
	}
	ok, err := m.swapBackend(inst, tokens, internal, false, readyTimeout(), accountRetry)
	if err != nil {
		return false, err
	}
	if ok {
		what := proxy
		if what == "" {
			what = country
		}
		m.logf("  %s: now using %s (public port unchanged)", inst.UID, what)
	}
	return ok, nil
}

// rotateTokensLocked gives a client a fresh account set. Caller holds the uid
// lock.
func (m *manager) rotateTokensLocked(inst *Instance) bool {
	tokens := m.allocateTokens(inst.UID, AccountsPerInstance)
	if len(tokens) == 0 {
		m.logf("  %s: no free account left, keeping the current set", inst.UID)
		return false
	}
	internal, err := m.st.nextPort("internal_port", m.opts.InternalPortBase)
	if err != nil {
		return false
	}
	m.mu.Lock()
	oldTokens := append([]string(nil), inst.Tokens...)
	m.mu.Unlock()
	ok, err := m.swapBackend(inst, tokens, internal, false, readyTimeout(), true)
	if err != nil {
		return false
	}
	if ok {
		m.releaseTokens(oldTokens)
	} else {
		for _, token := range tokens {
			_ = m.st.setAccountState(token, "free", "")
		}
	}
	return ok
}

func (m *manager) checkRotations(ctx context.Context) {
	if !m.rotateMu.TryLock() {
		return
	}
	defer m.rotateMu.Unlock()
	for _, uid := range m.instanceUIDs() {
		select {
		case <-ctx.Done():
			return
		default:
		}
		unlock := m.lockUID(uid)
		inst := m.getInstance(uid)
		if inst != nil {
			m.mu.Lock()
			tokens := append([]string(nil), inst.Tokens...)
			parked := inst.parked
			m.mu.Unlock()
			if len(tokens) > 0 && !parked {
				accounts, err := m.st.accounts()
				if err == nil {
					var best, limit int64
					for _, token := range tokens {
						if a, ok := accountByToken(accounts, token); ok {
							if a.QuotaLeft > best {
								best = a.QuotaLeft
							}
							if a.QuotaMax > limit {
								limit = a.QuotaMax
							}
						}
					}
					if limit > 0 && float64(best) < float64(limit)*RotateQuotaFraction {
						m.logf("  %s: quota low (%d/%d), rotating accounts", uid, best, limit)
						m.rotateTokensLocked(inst)
						m.rotationPause(ctx)
					}
				}
			}
		}
		unlock()
	}
}

func (m *manager) rotationPause(ctx context.Context) {
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
	}
}

func accountByToken(accounts []Account, token string) (Account, bool) {
	for _, a := range accounts {
		if a.Token == token {
			return a, true
		}
	}
	return Account{}, false
}

func (m *manager) supervise(ctx context.Context) {
	for _, uid := range m.instanceUIDs() {
		select {
		case <-ctx.Done():
			return
		default:
		}
		unlock := m.lockUID(uid)
		inst := m.getInstance(uid)
		if inst != nil {
			m.mu.Lock()
			backend, parked := inst.backend, inst.parked
			tokens := append([]string(nil), inst.Tokens...)
			m.mu.Unlock()
			if !parked && (backend == nil || !backend.alive()) {
				why := "no backend"
				if backend != nil {
					why = "urnproxy exited"
				}
				m.logf("  %s: %s, restarting", uid, why)
				internal, err := m.st.nextPort("internal_port", m.opts.InternalPortBase)
				if err == nil {
					_, _ = m.swapBackend(inst, tokens, internal, false, burstTimeout(), true)
				}
			}
		}
		unlock()
	}
}

// startup restores every stored instance after taking ownership of the host's
// adapter processes.
func (m *manager) startup(ctx context.Context) error {
	if _, err := m.refreshAccounts(); err != nil {
		return err
	}
	m.killOurBackends()
	rows, err := m.st.instances()
	if err != nil {
		return err
	}
	for i := range rows {
		inst := &rows[i]
		tokens := inst.Tokens
		if len(tokens) == 0 {
			tokens = m.allocateTokens(inst.UID, AccountsPerInstance)
		}
		front := m.newFront(inst, inst.PublicPort)
		if err := front.start(); err != nil {
			return err
		}
		inst.front = front
		// Register before swapping: sweepOrphans must see this port as live.
		m.addInstance(inst)
		if _, err := m.swapBackend(inst, tokens, inst.InternalPort, false, burstTimeout(), true); err != nil {
			return err
		}
		m.mu.Lock()
		if len(inst.Tokens) == 0 {
			inst.Tokens = tokens
		}
		snapshot := *inst
		m.mu.Unlock()
		if err := m.st.putInstance(&snapshot); err != nil {
			return err
		}
		m.logf("  %s: restored on %s:%d", inst.UID, m.opts.BindHost, inst.PublicPort)
	}
	return nil
}

func (m *manager) mainLoop(ctx context.Context) {
	interval := durationSeconds(m.opts.PollInterval)
	if interval <= 0 {
		interval = durationSeconds(defaultPollIntervalSecs)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if err := m.cycle(ctx); err != nil {
			m.logf("poll cycle failed: %v", err)
		}
	}
}

func (m *manager) cycle(ctx context.Context) error {
	if _, err := m.refreshAccounts(); err != nil {
		return err
	}
	m.probeQuota(ctx)
	m.supervise(ctx)
	m.checkRotations(ctx)
	return nil
}

func (m *manager) shutdown() {
	m.mu.Lock()
	instances := append([]*Instance(nil), m.instances...)
	m.mu.Unlock()
	for _, inst := range instances {
		m.mu.Lock()
		front := inst.front
		backend := inst.backend
		m.mu.Unlock()
		if front != nil {
			front.close()
		}
		if backend != nil {
			backend.stop(10 * time.Second)
		}
	}
}

// ---- status ---------------------------------------------------------------

type instanceView struct {
	UID          string  `json:"uid"`
	Port         int     `json:"port"`
	Proxy        string  `json:"proxy"`
	Country      string  `json:"country"`
	Upstream     string  `json:"upstream"`
	Accounts     int     `json:"accounts"`
	CreatedAt    float64 `json:"created_at"`
	RotatedAt    float64 `json:"rotated_at"`
	BackendAlive bool    `json:"backend_alive"`
	Parked       bool    `json:"parked,omitempty"`
}

type statusInstance struct {
	instanceView
	Relays         int    `json:"relays"`
	QuotaLeftBytes *int64 `json:"quota_left_bytes,omitempty"`
	QuotaMaxBytes  *int64 `json:"quota_max_bytes,omitempty"`
}

type accountTotals struct {
	Total          int   `json:"total"`
	Free           int   `json:"free"`
	Assigned       int   `json:"assigned"`
	Dead           int   `json:"dead"`
	QuotaLeftBytes int64 `json:"quota_left_bytes"`
}

type statusView struct {
	Host      string           `json:"host"`
	Instances []statusInstance `json:"instances"`
	Accounts  accountTotals    `json:"accounts"`
}

func (m *manager) viewOf(inst *Instance) instanceView {
	m.mu.Lock()
	defer m.mu.Unlock()
	return instanceView{
		UID:          inst.UID,
		Port:         inst.PublicPort,
		Proxy:        "socks5://" + net.JoinHostPort(m.opts.BindHost, strconv.Itoa(inst.PublicPort)),
		Country:      inst.Country,
		Upstream:     inst.Proxy,
		Accounts:     len(inst.Tokens),
		CreatedAt:    inst.CreatedAt,
		RotatedAt:    inst.RotatedAt,
		BackendAlive: inst.backend != nil && inst.backend.alive(),
		Parked:       inst.parked,
	}
}

func (m *manager) status() (statusView, error) {
	accounts, err := m.st.accounts()
	if err != nil {
		return statusView{}, err
	}
	byToken := make(map[string]Account, len(accounts))
	totals := accountTotals{Total: len(accounts)}
	for _, a := range accounts {
		byToken[a.Token] = a
		switch a.State {
		case "free":
			totals.Free++
		case "assigned":
			totals.Assigned++
		case "dead":
			totals.Dead++
		}
		totals.QuotaLeftBytes += a.QuotaLeft
	}
	out := statusView{
		Host:      m.opts.BindHost,
		Instances: make([]statusInstance, 0),
		Accounts:  totals,
	}
	m.mu.Lock()
	instances := append([]*Instance(nil), m.instances...)
	m.mu.Unlock()
	for _, inst := range instances {
		item := statusInstance{instanceView: m.viewOf(inst)}
		m.mu.Lock()
		front := inst.front
		tokens := append([]string(nil), inst.Tokens...)
		m.mu.Unlock()
		if front != nil {
			item.Relays = front.totalRelays()
		}
		var quotaLeft, quotaMax int64
		for _, token := range tokens {
			if a, ok := byToken[token]; ok {
				quotaLeft += a.QuotaLeft
				quotaMax += a.QuotaMax
			}
		}
		if m.opts.Profile != ProfileRoar {
			item.QuotaLeftBytes = &quotaLeft
			item.QuotaMaxBytes = &quotaMax
		}
		out.Instances = append(out.Instances, item)
	}
	return out, nil
}

func (m *manager) subscription(uid string) string {
	m.mu.Lock()
	instances := append([]*Instance(nil), m.instances...)
	m.mu.Unlock()
	var selected []*Instance
	if uid != "" {
		for _, inst := range instances {
			if inst.UID == uid {
				selected = append(selected, inst)
				break
			}
		}
	} else {
		selected = instances
	}
	lines := []string{"proxies:"}
	for _, inst := range selected {
		lines = append(lines,
			fmt.Sprintf("  - name: \"urn-%s\"", inst.UID),
			"    type: socks5",
			fmt.Sprintf("    server: %s", m.opts.BindHost),
			fmt.Sprintf("    port: %d", inst.PublicPort),
			"    udp: false",
		)
	}
	lines = append(lines, "proxy-groups:")
	lines = append(lines, "  - name: urn", "    type: select", "    proxies:")
	for _, inst := range selected {
		lines = append(lines, fmt.Sprintf("      - \"urn-%s\"", inst.UID))
	}
	lines = append(lines, "rules:", "  - MATCH,urn")
	return strings.Join(lines, "\n") + "\n"
}

// ---- helpers --------------------------------------------------------------

func runServer(ctx context.Context, opts Options) error {
	if err := opts.Resolve(); err != nil {
		return err
	}
	if err := opts.Validate(); err != nil {
		return err
	}
	if opts.BindHost == "" {
		deadline := time.Now().Add(durationSeconds(opts.BindWait))
		for {
			opts.BindHost = DetectBindHost()
			if opts.BindHost != "" {
				break
			}
			if time.Now().After(deadline) {
				return errors.New("could not determine the Tailscale address; pass --bind-host explicitly")
			}
			fmt.Println("waiting for the Tailscale address...")
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(5 * time.Second):
			}
		}
	}
	if err := os.MkdirAll(opts.LogDir, 0o755); err != nil {
		return err
	}
	_ = os.Chmod(opts.LogDir, 0o700)
	if _, err := os.Stat(opts.DB); err == nil {
		_ = os.Chmod(opts.DB, 0o600)
	}
	st, err := openStore(opts.DB)
	if err != nil {
		return err
	}
	defer st.Close()
	m := newManager(opts, st)
	server, err := m.startAPI()
	if err != nil {
		return err
	}
	m.logf("api on http://%s", server.addr)
	go m.warmer(ctx)
	if err := m.startup(ctx); err != nil {
		server.close()
		return err
	}
	go m.mainLoop(ctx)
	go m.parkLoop(ctx)
	<-ctx.Done()
	server.close()
	m.shutdown()
	return nil
}

// Run starts the urn role and blocks until ctx is cancelled. Env and flags
// match urnpool.py; Options.Resolve supplies the live default paths.
func Run(ctx context.Context, opts Options) error {
	return runServer(ctx, opts)
}
