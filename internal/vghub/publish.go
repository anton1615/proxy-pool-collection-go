package vghub

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ParseQ decodes the daemon's q JSON column.
func ParseQ(value any) map[string]any {
	s := strOf(value)
	if s == "" {
		return nil
	}
	var q map[string]any
	if err := json.Unmarshal([]byte(s), &q); err != nil {
		return nil
	}
	return q
}

// BuildRiskMap builds ip -> {"r": risk, "f": "xyz"} for profiled nodes only.
func BuildRiskMap(nodes *Nodes) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, n := range nodes.m {
		if toInt(n["veto"], 0) == 1 {
			continue
		}
		ip := strOf(n["ip"])
		if ip == "" || strOf(n["q_ip"]) != ip {
			continue
		}
		q := ParseQ(n["q"])
		if q == nil {
			continue
		}
		risk, ok := numberOK(q["risk"])
		if !ok {
			continue
		}
		r := int(risk)
		if r < 0 {
			r = 0
		}
		if r > 100 {
			r = 100
		}
		flag := func(key string) byte {
			if truthy(q[key]) {
				return '1'
			}
			return '0'
		}
		out[ip] = map[string]any{"r": r, "f": string([]byte{flag("proxy"), flag("hosting"), flag("mobile")})}
	}
	return out
}

func truthy(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0
	case int64:
		return x != 0
	case string:
		return x != "" && x != "0" && x != "false"
	}
	return false
}

// PublishCounts is one build_nodes_doc pass's accounting.
type PublishCounts struct {
	Published       int
	Truncated       int
	AliveCandidates int
	Stale           int
	Live            int
	WithPort        int
	Vetoed          int
	WithSP          int
	Unverified      int
}

// BuildNodesDoc builds the compact publish payload.
func (c Config) BuildNodesDoc(nodes *Nodes, qmap map[string]map[string]any, stamp string,
	nowMs int64, publishMax int, gpPort int, requireSP bool) ([]map[string]any, PublishCounts) {
	windowMs := int64(c.PublishWindowFactor) * int64(c.RoundIntervalS) * 1000
	alive := make([]Node, 0)
	counts := PublishCounts{}
	for _, host := range nodes.order {
		n := nodes.m[host]
		if toInt(n["alive"], 0) != 1 {
			continue
		}
		if toInt(n["veto"], 0) == 1 {
			counts.Vetoed++
		}
		okMs := isoToMillis(n["last_ok"])
		if okMs == 0 || nowMs-okMs > windowMs {
			counts.Stale++
			continue
		}
		if requireSP && toFloat(n["sp_ewma"], 0) <= 0 {
			counts.Unverified++
			continue
		}
		alive = append(alive, n)
	}
	sort.SliceStable(alive, func(i, j int) bool {
		ai, aj := toInt(alive[i]["score_own"], 0), toInt(alive[j]["score_own"], 0)
		if ai != aj {
			return ai > aj
		}
		si, sj := toInt(alive[i]["sessions"], 0), toInt(alive[j]["sessions"], 0)
		if si != sj {
			return si > sj
		}
		return toFloat(alive[i]["speed_mbps"], 0) > toFloat(alive[j]["speed_mbps"], 0)
	})
	counts.AliveCandidates = len(alive)
	if len(alive) > publishMax {
		counts.Truncated = len(alive) - publishMax
		alive = alive[:publishMax]
	}
	out := make([]map[string]any, 0, len(alive))
	for _, n := range alive {
		src := toStrings(n["sources"])
		ip := strOf(n["ip"])
		if ip == "" {
			continue
		}
		tcp := toInt(n["tcp_port"], 0)
		udp := toInt(n["udp_port"], 0)
		gp := toInt(n["gp"], 0) != 0
		if !gp {
			for _, s := range src {
				if s == "giamping_gp" {
					gp = true
					break
				}
			}
		}
		var kind string
		var port int64
		switch {
		case gp:
			kind, port = "g", int64(gpPort)
		case tcp > 0:
			kind, port = "t", tcp
		case udp > 0:
			kind, port = "u", udp
		default:
			continue
		}
		node := map[string]any{
			"ip": ip,
			"p":  port,
			"k":  kind,
			"sc": toInt(n["score_own"], 0),
			"pi": toInt(n["rtt_ms"], 0),
		}
		if cc := strings.ToUpper(strOf(n["country"])); cc != "" {
			node["cc"] = cc
		}
		if toInt(n["sp_n"], 0) > 0 && n["sp_ewma"] != nil {
			node["sp"] = math.RoundToEven(toFloat(n["sp_ewma"], 0)*10) / 10
			counts.WithSP++
		}
		if toFloat(n["sp_ewma"], 0) > 0 {
			if age, ok := epochSeconds(n["sp_ts"]); ok &&
				(float64(nowMs)/1000.0-age) <= float64(2*c.RoundIntervalS) {
				node["u"] = 1
			}
		}
		if risk, ok := qmap[ip]; ok {
			node["r"] = risk["r"]
			node["f"] = risk["f"]
		}
		out = append(out, node)
		if toInt(n["sessions"], 0) > 0 {
			counts.Live++
		}
		if tcp != 0 || udp != 0 {
			counts.WithPort++
		}
	}
	counts.Published = len(out)
	return out, counts
}

// BuildStats renders the hub-stats.json document.
func (c Config) BuildStats(nodes *Nodes, sourceStats map[string]SourceStat,
	runs []RunEntry, durationSeconds float64, live, withPort int, extra map[string]any) map[string]any {
	byCountry := map[string]int{}
	for _, n := range nodes.m {
		cc := strOf(n["country"])
		if cc != "" {
			byCountry[cc]++
		}
	}
	type ccCount struct {
		cc string
		n  int
	}
	ordered := make([]ccCount, 0, len(byCountry))
	for cc, n := range byCountry {
		ordered = append(ordered, ccCount{cc, n})
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].n != ordered[j].n {
			return ordered[i].n > ordered[j].n
		}
		return ordered[i].cc < ordered[j].cc
	})
	top := make([]any, 0, 10)
	for i, item := range ordered {
		if i >= 10 {
			break
		}
		top = append(top, []any{item.cc, item.n})
	}
	bySource := map[string]int{}
	sources := map[string]SourceStat{}
	for _, name := range SourceOrder {
		st := sourceStats[name]
		bySource[name] = st.Count
		sources[name] = st
	}
	trend := map[string]any{"runs": len(runs)}
	for _, key := range []string{"added", "updated", "missing"} {
		sum := int64(0)
		for _, r := range runs {
			switch key {
			case "added":
				sum += r.Added
			case "updated":
				sum += r.Updated
			case "missing":
				sum += r.Missing
			}
		}
		trend[key] = sum
	}
	byCountryDoc := map[string]int{}
	for _, item := range ordered {
		byCountryDoc[item.cc] = item.n
	}
	doc := map[string]any{
		"updated_at":    c.nowISO(),
		"duration_s":    durationSeconds,
		"total":         nodes.Len(),
		"live":          live,
		"with_port":     withPort,
		"by_source":     bySource,
		"by_country":    byCountryDoc,
		"top_countries": top,
		"sources":       sources,
		"runs":          runs,
		"trend":         trend,
		"store_path":    c.DBPath,
	}
	for k, v := range extra {
		doc[k] = v
	}
	return doc
}

// AtomicWriteJSON writes compact JSON via a same-directory temp file + rename.
func AtomicWriteJSON(path string, payload any, uid, gid int) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return err
	}
	data := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	return AtomicWriteBytes(path, data, uid, gid)
}

// AtomicWriteBytes writes raw bytes atomically, chowning when root.
func AtomicWriteBytes(path string, data []byte, uid, gid int) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-"+filepath.Base(path)+"-")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o644); err != nil {
		return err
	}
	if os.Geteuid() == 0 && uid >= 0 {
		_ = os.Chown(name, uid, gid)
	}
	return os.Rename(name, path)
}

// ReadPrevPublished reads the previous hub-nodes.json total for the shrink guard.
func (c Config) ReadPrevPublished() int {
	data, err := os.ReadFile(filepath.Join(c.PublishDir, "hub-nodes.json"))
	if err != nil {
		return 0
	}
	var doc struct {
		Total int `json:"total"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return 0
	}
	return doc.Total
}

// ShrinkGuard reports whether this round must keep the previous hub-nodes.json.
func (c Config) ShrinkGuard(prevPublished, published int) bool {
	return prevPublished >= c.ShrinkMinBase && float64(published) < c.ShrinkRatio*float64(prevPublished)
}
