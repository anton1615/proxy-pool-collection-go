package vghub

import "sort"

// mergeEntry is the per-host accumulator of one round.
type mergeEntry struct {
	fields     map[string]any
	prio       map[string]int
	ips        map[string]bool
	sources    map[string]bool
	sourceSeen map[string]string
	seq        int
}

// MergeRound applies field-level priority (higher wins; first writer keeps ties).
func MergeRound(records map[string][]Node, stamp string) map[string]*mergeEntry {
	merged := map[string]*mergeEntry{}
	nextSeq := 0
	sources := append([]string(nil), SourceOrder...)
	sort.SliceStable(sources, func(i, j int) bool {
		pi, pj := sourcePriority[sources[i]], sourcePriority[sources[j]]
		if pi != pj {
			return pi > pj
		}
		return sourceIndex(sources[i]) < sourceIndex(sources[j])
	})
	for _, source := range sources {
		priority := sourcePriority[source]
		for _, rec := range records[source] {
			host := stripHost(strOf(rec["host"]))
			if host == "" {
				continue
			}
			entry := merged[host]
			if entry == nil {
				entry = &mergeEntry{
					fields: map[string]any{}, prio: map[string]int{},
					ips: map[string]bool{}, sources: map[string]bool{},
					sourceSeen: map[string]string{}, seq: nextSeq,
				}
				nextSeq++
				merged[host] = entry
			}
			for key, value := range rec {
				if key == "host" {
					continue
				}
				if key == "ips" {
					addIPs(entry, value)
					continue
				}
				if value == nil || isEmptyValue(value) {
					continue
				}
				if _, ok := entry.fields[key]; !ok || priority > entry.prio[key] {
					entry.fields[key] = value
					entry.prio[key] = priority
				}
			}
			entry.sources[source] = true
			entry.sourceSeen[source] = stamp
		}
	}
	return merged
}

func addIPs(entry *mergeEntry, value any) {
	switch v := value.(type) {
	case []string:
		for _, ip := range v {
			if ip != "" {
				entry.ips[ip] = true
			}
		}
	case []any:
		for _, raw := range v {
			if s := strOf(raw); s != "" {
				entry.ips[s] = true
			}
		}
	case string:
		if v != "" {
			entry.ips[v] = true
		}
	}
}

func isEmptyValue(v any) bool {
	switch x := v.(type) {
	case string:
		return x == ""
	}
	return false
}

// ApplyCountryBackfill fills missing country codes from country_long.
func ApplyCountryBackfill(merged map[string]*mergeEntry) {
	longToCC := map[string]string{}
	for _, entry := range merged {
		cc := strOf(entry.fields["country"])
		long := strOf(entry.fields["country_long"])
		if cc != "" && long != "" {
			key := upper(long)
			if _, ok := longToCC[key]; !ok {
				longToCC[key] = upper(cc)
			}
		}
	}
	for _, entry := range merged {
		if strOf(entry.fields["country"]) == "" && strOf(entry.fields["country_long"]) != "" {
			if cc, ok := longToCC[upper(strOf(entry.fields["country_long"]))]; ok {
				entry.fields["country"] = cc
			}
		}
	}
}

func upper(s string) string {
	out := []byte(s)
	for i, b := range out {
		if b >= 'a' && b <= 'z' {
			out[i] = b - 32
		}
	}
	return string(out)
}

// Nodes is an insertion-ordered node store (Python dict order).
type Nodes struct {
	m     map[string]Node
	order []string
}

// NewNodes builds an empty store.
func NewNodes() *Nodes { return &Nodes{m: map[string]Node{}} }

// Len returns the node count.
func (n *Nodes) Len() int {
	if n == nil {
		return 0
	}
	return len(n.order)
}

// Get returns a node by host.
func (n *Nodes) Get(host string) (Node, bool) {
	v, ok := n.m[host]
	return v, ok
}

// Set inserts or replaces a node, keeping first-insertion order.
func (n *Nodes) Set(host string, node Node) {
	if _, ok := n.m[host]; !ok {
		n.order = append(n.order, host)
	}
	n.m[host] = node
}

// Order returns the host order slice.
func (n *Nodes) Order() []string { return n.order }

// Map exposes the underlying map for read-mostly passes.
func (n *Nodes) Map() map[string]Node { return n.m }

// BuildNode constructs a fresh store node (probe/daemon columns defaulted).
func BuildNode(host string, data map[string]any, ips map[string]bool,
	sources map[string]bool, sourceSeen map[string]string,
	firstSeen, lastSeen, lastChanged string) Node {
	node := Node{"host": host}
	for _, key := range DataFields {
		if v, ok := data[key]; ok {
			node[key] = v
		} else {
			node[key] = fieldDefaults[key]
		}
	}
	node["ips"] = sortedIPs(setSlice(ips))
	node["sources"] = orderedSources(sources)
	seen := map[string]string{}
	for _, s := range SourceOrder {
		if v, ok := sourceSeen[s]; ok {
			seen[s] = v
		}
	}
	node["source_seen"] = seen
	node["first_seen"] = firstSeen
	node["last_seen"] = lastSeen
	node["last_changed"] = lastChanged
	if sources["giamping_gp"] {
		node["gp"] = int64(1)
	} else {
		node["gp"] = int64(0)
	}
	node["alive"] = int64(0)
	node["last_ok"] = ""
	node["last_probe_ts"] = ""
	node["rtt_ms"] = int64(0)
	node["score_own"] = int64(0)
	node["alive_ewma"] = nil
	node["streak"] = int64(0)
	node["flap"] = int64(0)
	node["probe_n"] = int64(0)
	node["probe_ok"] = int64(0)
	node["prev_alive"] = int64(-1)
	return node
}

func setSlice(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func orderedSources(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for _, s := range SourceOrder {
		if m[s] {
			out = append(out, s)
		}
	}
	return out
}

// CarryFields are per-node probe/state/daemon columns not rebuilt by merge.
var CarryFields = append(append([]string{
	"alive", "last_ok", "last_probe_ts", "rtt_ms", "fail_run",
}, []string{
	"alive_ewma", "streak", "flap", "probe_n", "probe_ok",
	"prev_alive", "score_own", "fail_run",
}...), []string{
	"sp_ewma", "sp_n", "sp_last", "sp_ts", "sp_fail",
	"q", "q_ip", "q_ts", "veto", "pc_ts", "pc_type", "pc_risk",
	"sa_score", "sa_ts", "x4_vpn", "x4_dc",
	"surv_ewma", "alive_long", "surv_ts",
	"u_ok", "u_ewma", "u_streak", "u_flap",
}...)

// MergeStore applies the round onto the persistent store; never deletes a node.
func MergeStore(nodes *Nodes, merged map[string]*mergeEntry, stamp string) (out *Nodes, added, updated, unchanged, missing int) {
	out = NewNodes()
	for _, host := range nodes.order {
		old := nodes.m[host]
		entry := merged[host]
		if entry == nil {
			missing++
			out.Set(host, old)
			continue
		}
		data := map[string]any{}
		for _, key := range DataFields {
			if v, ok := old[key]; ok {
				data[key] = v
			} else {
				data[key] = fieldDefaults[key]
			}
		}
		for key, value := range entry.fields {
			data[key] = value
		}
		ips := map[string]bool{}
		for _, ip := range toStrings(old["ips"]) {
			ips[ip] = true
		}
		for ip := range entry.ips {
			ips[ip] = true
		}
		sources := map[string]bool{}
		for _, s := range toStrings(old["sources"]) {
			sources[s] = true
		}
		for s := range entry.sources {
			sources[s] = true
		}
		seen := map[string]string{}
		for k, v := range stringMap(old["source_seen"]) {
			seen[k] = v
		}
		for k, v := range entry.sourceSeen {
			seen[k] = v
		}
		changed := changedNode(data, old, ips)
		first := strOf(old["first_seen"])
		if first == "" {
			first = stamp
		}
		lastChanged := strOf(old["last_changed"])
		if lastChanged == "" {
			lastChanged = stamp
		}
		if changed {
			lastChanged = stamp
		}
		node := BuildNode(host, data, ips, sources, seen, first, stamp, lastChanged)
		for _, carry := range CarryFields {
			if v, ok := old[carry]; ok {
				node[carry] = v
			}
		}
		out.Set(host, node)
		if changed {
			updated++
		}
	}
	addedHosts := make([]string, 0)
	for host := range merged {
		if _, ok := out.m[host]; ok {
			continue
		}
		addedHosts = append(addedHosts, host)
	}
	// Brand-new hosts in the round's discovery order (Python dict insertion).
	sort.SliceStable(addedHosts, func(i, j int) bool {
		return merged[addedHosts[i]].seq < merged[addedHosts[j]].seq
	})
	for _, host := range addedHosts {
		entry := merged[host]
		data := map[string]any{}
		for k, v := range fieldDefaults {
			data[k] = v
		}
		for k, v := range entry.fields {
			data[k] = v
		}
		node := BuildNode(host, data, entry.ips, entry.sources, entry.sourceSeen,
			stamp, stamp, stamp)
		out.Set(host, node)
		added++
	}
	unchanged = len(merged) - added - updated
	if unchanged < 0 {
		unchanged = 0
	}
	return out, added, updated, unchanged, missing
}

func changedNode(data map[string]any, old Node, ips map[string]bool) bool {
	oldIPs := sortedIPs(toStrings(old["ips"]))
	newIPs := sortedIPs(setSlice(ips))
	if !sameStrings(oldIPs, newIPs) {
		return true
	}
	for _, key := range DataFields {
		oldVal, ok := old[key]
		if !ok {
			oldVal = fieldDefaults[key]
		}
		if !sameValue(data[key], oldVal) {
			return true
		}
	}
	return false
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func toStrings(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, raw := range x {
			if s := strOf(raw); s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		if x == "" {
			return nil
		}
		return []string{x}
	}
	return nil
}

func stringMap(v any) map[string]string {
	out := map[string]string{}
	switch x := v.(type) {
	case map[string]string:
		for k, val := range x {
			out[k] = val
		}
	case map[string]any:
		for k, raw := range x {
			if s := strOf(raw); s != "" {
				out[k] = s
			}
		}
	}
	return out
}
