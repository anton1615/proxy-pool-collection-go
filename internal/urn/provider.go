package urn

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// provider is both a hub-open.json entry and an API provider row. The hub
// document carries sp/fail/sp_ts/ip; the API adds tier/bps only.
type provider struct {
	ID     string   `json:"id"`
	IP     string   `json:"ip"`
	SP     *float64 `json:"sp"`
	Fail   int      `json:"fail"`
	SPTS   float64  `json:"sp_ts"`
	Tier   int      `json:"tier"`
	BPS    int      `json:"bps"`
	City   string   `json:"city"`
	Region string   `json:"region"`
}

type providerOut struct {
	ID     string `json:"id"`
	Tier   int    `json:"tier"`
	BPS    int    `json:"bps"`
	City   string `json:"city"`
	Region string `json:"region"`
}

type hubDoc struct {
	UpdatedAt float64    `json:"updated_at"`
	Providers []provider `json:"providers"`
}

func (m *manager) readHubOpen() (hubDoc, error) {
	var doc hubDoc
	raw, err := os.ReadFile(m.opts.HubOpen)
	if err != nil {
		return doc, err
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return doc, err
	}
	return doc, nil
}

// hubProviders is the global scope: the hub's provider table, bounded to the
// last 48 h and minus daemon-proven-dead nodes.
func (m *manager) hubProviders() []provider {
	db, err := sql.Open("sqlite", "file:"+m.opts.HubDB+"?mode=ro")
	if err != nil {
		return nil
	}
	defer db.Close()
	var newest sql.NullFloat64
	if err := db.QueryRow("SELECT MAX(last_seen) FROM providers").Scan(&newest); err != nil || !newest.Valid {
		return nil
	}
	rows, err := db.Query(`SELECT client_id, exit_ip, sp_ewma, sp_fail FROM providers
		WHERE last_seen>=? AND sp_fail<?`, newest.Float64-48*3600, deadFails)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []provider
	for rows.Next() {
		var id string
		var ip sql.NullString
		var sp sql.NullFloat64
		var fail sql.NullInt64
		if err := rows.Scan(&id, &ip, &sp, &fail); err != nil {
			return out
		}
		p := provider{ID: id, IP: ip.String, Fail: int(fail.Int64)}
		if sp.Valid {
			v := sp.Float64
			p.SP = &v
		}
		out = append(out, p)
	}
	return out
}

func (m *manager) hubIPMap(ids []string) map[string]string {
	out := map[string]string{}
	if len(ids) == 0 {
		return out
	}
	db, err := sql.Open("sqlite", "file:"+m.opts.HubDB+"?mode=ro")
	if err != nil {
		return out
	}
	defer db.Close()
	for start := 0; start < len(ids); start += 400 {
		end := start + 400
		if end > len(ids) {
			end = len(ids)
		}
		chunk := ids[start:end]
		placeholders := make([]string, len(chunk))
		args := make([]any, len(chunk))
		for i, id := range chunk {
			placeholders[i] = "?"
			args[i] = id
		}
		query := "SELECT client_id, exit_ip FROM providers WHERE exit_ip IS NOT NULL AND client_id IN (" +
			strings.Join(placeholders, ",") + ")"
		rows, err := db.Query(query, args...)
		if err != nil {
			continue
		}
		for rows.Next() {
			var id, ip string
			if err := rows.Scan(&id, &ip); err == nil {
				out[id] = ip
			}
		}
		rows.Close()
	}
	return out
}

func (m *manager) providerExitIP(pid string) string {
	if pid == "" {
		return ""
	}
	if ip, ok := m.hubIPMap([]string{pid})[pid]; ok && ip != "" {
		return ip
	}
	doc, err := m.readHubOpen()
	if err != nil {
		return ""
	}
	for _, p := range doc.Providers {
		if p.ID == pid && p.IP != "" {
			return p.IP
		}
	}
	return ""
}

// locationList returns country locations from the URnetwork API, cached for
// 600 s and sorted by name.
func (m *manager) locationList(ctx context.Context) ([]location, error) {
	now := m.now()
	m.cacheMu.Lock()
	if cached := m.locationsN; cached != nil && now.Sub(cached.at) < providerCacheSeconds*time.Second {
		out := cached.loc
		m.cacheMu.Unlock()
		return out, nil
	}
	m.cacheMu.Unlock()

	accounts, err := m.st.accounts()
	if err != nil {
		return nil, err
	}
	jwt := ""
	if len(accounts) > 0 {
		jwt, err = m.login(accounts[0].Token)
		if err != nil {
			return nil, err
		}
	}
	locs, err := m.api.locations(ctx, jwt)
	if err != nil {
		return nil, err
	}
	out := make([]location, 0, len(locs))
	for _, l := range locs {
		if l.Type == "country" && l.Providers != 0 {
			out = append(out, l)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	m.cacheMu.Lock()
	m.locationsN = &locationsCacheEntry{at: now, loc: out}
	m.cacheMu.Unlock()
	return out, nil
}

// providerList enumerates a country's providers through find-providers2. A
// non-positive limit pages until the API runs out and backs off on 429; that
// is the warmer's path. A positive limit is the per-request quick path.
func (m *manager) providerList(ctx context.Context, country string, limit int, maxAge time.Duration) ([]provider, error) {
	key := strings.ToLower(country)
	now := m.now()
	m.cacheMu.Lock()
	cached := m.providersN[key]
	if cached != nil && now.Sub(cached.at) < maxAge {
		// Callers may enrich provider IPs (the cooldown filter does); hand
		// out a copy so concurrent picks cannot race on the cached slice.
		val := append([]provider{}, cached.val...)
		m.cacheMu.Unlock()
		return val, nil
	}
	m.cacheMu.Unlock()

	accounts, err := m.st.accounts()
	if err != nil {
		return nil, err
	}
	jwt := ""
	if len(accounts) > 0 {
		account := accounts[m.randIntN(len(accounts))]
		jwt, err = m.login(account.Token)
		if err != nil {
			return nil, err
		}
	}
	locs, err := m.api.locations(ctx, jwt)
	if err != nil {
		return nil, err
	}
	var match *location
	for i := range locs {
		l := &locs[i]
		if key == strings.ToLower(l.CountryCode) || key == strings.ToLower(l.Name) {
			match = l
			break
		}
	}
	if match == nil {
		return nil, nil
	}
	var out []provider
	var exclude []string
	if limit > 0 || cached == nil {
		out = []provider{}
		exclude = []string{}
	} else {
		out = append([]provider{}, cached.val...)
		for _, p := range out {
			exclude = append(exclude, p.ID)
		}
	}
	backoffs := 0
	for limit <= 0 || len(out) < limit {
		got, err := m.api.findProviders(ctx, jwt, match.LocationID, 100, exclude)
		if err != nil {
			var apiErr *apiError
			if limit <= 0 && errors.As(err, &apiErr) && apiErr.Code == 429 && backoffs < 10 {
				backoffs++
				m.logf("  providers %s: 429, backing off (%d/10)", key, backoffs)
				m.sleep(30 * time.Second)
				continue
			}
			return nil, err
		}
		backoffs = 0
		if len(got) == 0 {
			break
		}
		for _, p := range got {
			exclude = append(exclude, p.ClientID)
			out = append(out, provider{
				ID: p.ClientID, Tier: p.Tier, BPS: p.BPS, City: p.City, Region: p.Region,
			})
		}
		m.sleep(250 * time.Millisecond)
	}
	m.cacheMu.Lock()
	m.providersN[key] = &providersCacheEntry{at: now, val: out}
	m.cacheMu.Unlock()
	m.logf("  providers %s: %d enumerated", key, len(out))
	return out, nil
}

// warmer keeps per-country provider lists warm so /rotate never blocks on a
// full enumeration.
func (m *manager) warmer(ctx context.Context) {
	for {
		locations, err := m.locationList(ctx)
		if err != nil {
			m.logf("warmer: locations unavailable: %v", err)
			if !sleepCtx(ctx, 60*time.Second) {
				return
			}
			continue
		}
		now := m.now()
		var todo []location
		for _, l := range locations {
			m.cacheMu.Lock()
			cached := m.providersN[strings.ToLower(l.Name)]
			m.cacheMu.Unlock()
			if cached == nil || now.Sub(cached.at) >= warmerTTLSeconds*time.Second {
				todo = append(todo, l)
			}
		}
		sort.SliceStable(todo, func(i, j int) bool { return todo[i].Providers > todo[j].Providers })
		for i, l := range todo {
			if i > 0 && !sleepCtx(ctx, time.Second) {
				return
			}
			if _, err := m.providerList(ctx, l.Name, 0, warmerTTLSeconds*time.Second); err != nil {
				m.logf("warmer: %s: %v", l.Name, err)
			}
		}
		if !sleepCtx(ctx, 300*time.Second) {
			return
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		select {
		case <-ctx.Done():
			return false
		default:
			return true
		}
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// ---- selection ------------------------------------------------------------

// pickProvider returns a provider id and a warning. The caller may ignore the
// error only when it has a fallback of its own.
func (m *manager) pickProvider(uid, scope string) (string, string, error) {
	if m.opts.Profile == ProfileRoar {
		return m.pickProviderRoar()
	}
	return m.pickProviderMain(uid, scope)
}

func (m *manager) pickProviderMain(uid, scope string) (string, string, error) {
	warning := ""
	doc, err := m.readHubOpen()
	if err == nil && m.nowFloat()-doc.UpdatedAt < hubFreshSeconds && len(doc.Providers) > 0 {
		provs := doc.Providers
		if scope == "global" {
			seen := make(map[string]bool, len(provs))
			for _, p := range provs {
				seen[p.ID] = true
			}
			for _, p := range m.hubProviders() {
				if !seen[p.ID] {
					provs = append(provs, p)
				}
			}
		}
		var good, rest []provider
		for _, p := range provs {
			if p.SP != nil && p.Fail == 0 {
				good = append(good, p)
			} else {
				rest = append(rest, p)
			}
		}
		// Weights are 1.0/0.0: only tier 1 serves while it has members.
		var tiers [][]provider
		var weights []float64
		if len(good) > 0 {
			tiers = append(tiers, good)
			weights = append(weights, 1.0)
		}
		// Tier 2 (unmeasured/failed) has weight 0 in this profile; it serves
		// only when no measured provider is left.
		if len(tiers) == 0 && len(rest) > 0 {
			tiers = append(tiers, rest)
			weights = append(weights, 1.0)
		}
		if len(tiers) > 0 {
			m.recentMu.Lock()
			cand := tiers[m.weightedChoice(weights)]
			allowed := m.cooldownOKProviders(uid, cand, false)
			if len(allowed) == 0 {
				allowed = cand
				warning = "cooldown_ignored"
			}
			groups := m.freshGroups(allowed)
			if len(groups) == 0 {
				groups = groupProviders(allowed)
			}
			if len(groups) > 0 {
				group := groups[m.randIntN(len(groups))]
				picked := group.items[m.randIntN(len(group.items))]
				m.recentPicks.add(picked.ID)
				m.recentIPs.add(group.key)
				m.recentMu.Unlock()
				return picked.ID, warning, nil
			}
			m.recentMu.Unlock()
		}
	}
	return m.pickFallback(uid, warning)
}

func (m *manager) pickProviderRoar() (string, string, error) {
	doc, err := m.readHubOpen()
	if err == nil && m.nowFloat()-doc.UpdatedAt < hubFreshSeconds && len(doc.Providers) > 0 {
		cutoff := m.nowFloat() - scoreTTLSeconds
		var freshTier, good, rest []provider
		for _, p := range doc.Providers {
			if p.SP != nil && p.Fail == 0 {
				good = append(good, p)
				if p.SPTS > cutoff {
					freshTier = append(freshTier, p)
				}
			} else {
				rest = append(rest, p)
			}
		}
		var tiers [][]provider
		var weights []float64
		if len(freshTier) > 0 {
			tiers = append(tiers, freshTier)
			weights = append(weights, 0.70)
		}
		if len(good) > 0 {
			tiers = append(tiers, good)
			weights = append(weights, 0.24)
		}
		if len(rest) > 0 {
			tiers = append(tiers, rest)
			weights = append(weights, 0.06)
		}
		if len(tiers) > 0 {
			m.recentMu.Lock()
			chosen := tiers[m.weightedChoice(weights)]
			pool := make([]provider, 0, len(chosen))
			for _, p := range chosen {
				if !m.recentPicks.contains(p.ID) {
					pool = append(pool, p)
				}
			}
			if len(pool) == 0 {
				pool = tiers[0]
			}
			picked := pool[m.randIntN(len(pool))]
			m.recentPicks.add(picked.ID)
			m.recentMu.Unlock()
			return picked.ID, "", nil
		}
	}
	return m.pickFallbackRoar()
}

func (m *manager) pickFallback(uid, warning string) (string, string, error) {
	locations, err := m.locationList(context.Background())
	if err != nil {
		return "", warning, err
	}
	var total float64
	for _, l := range locations {
		total += float64(l.Providers)
	}
	if total == 0 {
		return "", warning, nil
	}
	pick := m.randFloat() * total
	chosen := locations[len(locations)-1]
	for _, l := range locations {
		pick -= float64(l.Providers)
		if pick <= 0 {
			chosen = l
			break
		}
	}
	providers, err := m.providerList(context.Background(), chosen.Name, 600, warmerStaleSeconds*time.Second)
	if err != nil {
		return "", warning, err
	}
	if len(providers) == 0 {
		return "", warning, nil
	}
	allowed := m.cooldownOKProviders(uid, providers, true)
	if len(allowed) == 0 {
		allowed = providers
		warning = "cooldown_ignored"
	}
	return pickFromGroups(m, groupProviders(allowed)), warning, nil
}

func (m *manager) pickFallbackRoar() (string, string, error) {
	locations, err := m.locationList(context.Background())
	if err != nil {
		return "", "", err
	}
	var total float64
	for _, l := range locations {
		total += float64(l.Providers)
	}
	if total == 0 {
		return "", "", nil
	}
	pick := m.randFloat() * total
	chosen := locations[len(locations)-1]
	for _, l := range locations {
		pick -= float64(l.Providers)
		if pick <= 0 {
			chosen = l
			break
		}
	}
	providers, err := m.providerList(context.Background(), chosen.Name, 600, warmerStaleSeconds*time.Second)
	if err != nil {
		return "", "", err
	}
	if len(providers) == 0 {
		return "", "", nil
	}
	return providers[m.randIntN(len(providers))].ID, "", nil
}

type providerGroup struct {
	key   string
	items []provider
}

func groupProviders(list []provider) []providerGroup {
	index := map[string]int{}
	var out []providerGroup
	for _, p := range list {
		key := p.IP
		if key == "" {
			key = p.ID
		}
		if i, ok := index[key]; ok {
			out[i].items = append(out[i].items, p)
			continue
		}
		index[key] = len(out)
		out = append(out, providerGroup{key: key, items: []provider{p}})
	}
	return out
}

// freshGroups drops providers and exit IPs seen in the last PICK_MEMORY picks.
func (m *manager) freshGroups(list []provider) []providerGroup {
	index := map[string]int{}
	var out []providerGroup
	for _, p := range list {
		if m.recentPicks.contains(p.ID) {
			continue
		}
		key := p.IP
		if key == "" {
			key = p.ID
		}
		if m.recentIPs.contains(key) {
			continue
		}
		if i, ok := index[key]; ok {
			out[i].items = append(out[i].items, p)
			continue
		}
		index[key] = len(out)
		out = append(out, providerGroup{key: key, items: []provider{p}})
	}
	return out
}

func pickFromGroups(m *manager, groups []providerGroup) string {
	if len(groups) == 0 {
		return ""
	}
	group := groups[m.randIntN(len(groups))]
	return group.items[m.randIntN(len(group.items))].ID
}

// ---- cooldowns ------------------------------------------------------------

func (m *manager) cooldownOKProviders(uid string, provs []provider, lookupIPs bool) []provider {
	if uid == "" {
		return provs
	}
	entries, err := m.st.cooldowns(uid, m.nowFloat())
	if err != nil || len(entries) == 0 {
		return provs
	}
	targets := map[string]bool{}
	targetIPs := map[string]bool{}
	var blocks []netip.Prefix
	for _, e := range entries {
		targets[e.Target] = true
		targetIPs[e.Target] = true
		if addr, err := netip.ParseAddr(e.Target); err == nil {
			targetIPs[addr.String()] = true
		}
		if e.HasIP && e.HasPfx && e.Prefix != 0 {
			addr, err := netip.ParseAddr(e.IP)
			if err != nil {
				continue
			}
			if e.Prefix < 0 || e.Prefix > addr.BitLen() {
				continue
			}
			blocks = append(blocks, netip.PrefixFrom(addr, e.Prefix).Masked())
		}
	}
	hubIPs := map[string]string{}
	if lookupIPs {
		ids := make([]string, 0, len(provs))
		for _, p := range provs {
			ids = append(ids, p.ID)
		}
		hubIPs = m.hubIPMap(ids)
	}
	out := make([]provider, 0, len(provs))
	for i := range provs {
		p := &provs[i]
		ip := p.IP
		if ip == "" {
			ip = hubIPs[p.ID]
		}
		if lookupIPs && ip != "" && p.IP == "" {
			p.IP = ip
		}
		if targets[p.ID] {
			continue
		}
		if ip != "" && targetIPs[ip] {
			continue
		}
		if ip != "" {
			if addr, err := netip.ParseAddr(ip); err == nil {
				blocked := false
				for _, b := range blocks {
					if b.Contains(addr) {
						blocked = true
						break
					}
				}
				if blocked {
					continue
				}
			}
		}
		out = append(out, *p)
	}
	return out
}

// ---- exit check -----------------------------------------------------------

// exitAlive verifies the instance's current exit passes traffic: SOCKS5
// CONNECT to 1.1.1.1:443 through the public front.
func (m *manager) exitAlive(inst *Instance) bool {
	const timeout = 12 * time.Second
	m.mu.Lock()
	port := inst.PublicPort
	m.mu.Unlock()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(m.opts.BindHost, strconv.Itoa(port)), timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return false
	}
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(conn, greeting); err != nil {
		return false
	}
	if greeting[0] != 5 || greeting[1] != 0 {
		return false
	}
	req := append([]byte{5, 1, 0, 1}, net.ParseIP("1.1.1.1").To4()...)
	req = append(req, 1, 187) // 443
	if _, err := conn.Write(req); err != nil {
		return false
	}
	reply := make([]byte, 4)
	n, err := conn.Read(reply)
	if err != nil && n < 2 {
		return false
	}
	return n >= 2 && reply[1] == 0
}
