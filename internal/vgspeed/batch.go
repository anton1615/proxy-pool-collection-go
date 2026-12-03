package vgspeed

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// AliveNode is one entry of publish/alive-nodes.json. It is the daemon's only
// source of node identity.
type AliveNode struct {
	IP      string
	CC      string
	K       string
	P       int
	TCPPort int
	UDPPort int
	Country string
}

// AliveNodesFile reads publish/alive-nodes.json. A missing or malformed file
// yields an empty list.
func AliveNodesFile(path string) []AliveNode {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc struct {
		Nodes []map[string]any `json:"nodes"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return nil
	}
	out := make([]AliveNode, 0, len(doc.Nodes))
	for _, n := range doc.Nodes {
		ip := anyStr(n["ip"])
		if ip == "" {
			continue
		}
		p, _ := toInt(n["p"])
		tcp, _ := toInt(n["tcp_port"])
		udp, _ := toInt(n["udp_port"])
		out = append(out, AliveNode{
			IP: ip, CC: anyStr(n["cc"]), K: anyStr(n["k"]),
			P: p, TCPPort: tcp, UDPPort: udp, Country: anyStr(n["country"]),
		})
	}
	return out
}

// PublishedCandidates returns (ip, isGP) pairs from hub-nodes.json, capped at
// the Python slice `[:40]`.
func PublishedCandidates(path string, limit int) [][2]any {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc struct {
		Nodes []map[string]any `json:"nodes"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return nil
	}
	var out [][2]any
	for _, n := range doc.Nodes {
		ip := anyStr(n["ip"])
		if ip == "" {
			continue
		}
		out = append(out, [2]any{ip, anyStr(n["k"]) == "g"})
		if len(out) >= limit {
			break
		}
	}
	return out
}

// BatchItem is one node rendered into the speed config.
type BatchItem struct {
	Target Target
	Name   string
	Block  string
}

func targetIsGP(t Target) bool {
	if !t.GP.Valid {
		return false
	}
	v := strings.TrimSpace(t.GP.String)
	return v != "" && v != "0"
}

func targetHasTCP(t Target) bool {
	return t.TCPPort.Valid && t.TCPPort.Int64 > 0
}

func targetTCPPort(t Target) int {
	if t.TCPPort.Valid {
		return int(t.TCPPort.Int64)
	}
	return 0
}

func targetUDPPort(t Target) int {
	if t.UDPPort.Valid {
		return int(t.UDPPort.Int64)
	}
	return 0
}

// RunBatch measures one batch through a single mihomo instance.
func RunBatch(ctx context.Context, db *DB, cfg Config, rt *Runtime, targets []Target) {
	start := time.Now()
	byIP := map[string]AliveNode{}
	for _, n := range AliveNodesFile(cfg.Alive) {
		byIP[n.IP] = n
	}

	cands := PublishedCandidates(cfg.Publish, 40)
	for i, t := range targets {
		if i >= 8 {
			break
		}
		cands = append(cands, [2]any{t.IP, targetIsGP(t)})
	}
	tmpl := HarvestTemplates(ctx, cfg, rt, cands)
	if tmpl["plain"] == "" {
		rt.logf("batch: no proxy template available (worker unreachable, no cache) -> sleep")
		sleepUnlessOneShot(cfg, rt, time.Duration(cfg.LoadSleep)*time.Second)
		return
	}
	gpPort := cfg.GPPort
	if p, ok := toInt(LoadGPCfg(cfg.GPCfg)["port"]); ok && p != 0 {
		gpPort = p
	}

	var items []BatchItem
	seenNames := map[string]bool{}
	for _, t := range targets {
		ip := t.IP
		ent, haveEnt := byIP[ip]
		gp := targetIsGP(t) || (haveEnt && ent.K == "g")
		cc := strings.ToUpper(ent.CC)
		if cc == "" {
			cc = strings.ToUpper(ent.Country)
		}
		name := fmt.Sprintf("VG-%s-%s", orDefault(cc, "UN"), ip)
		if seenNames[name] {
			rt.logf("peer %s ip=%s SKIP (duplicate name %s)", t.Host, ip, name)
			continue
		}
		seenNames[name] = true
		if gp {
			if _, ok := tmpl["gp"]; !ok {
				rt.logf("peer %s ip=%s SKIP (no gp template)", t.Host, ip)
				continue
			}
			items = append(items, BatchItem{Target: t, Name: name,
				Block: RenderBlock(tmpl["gp"], name, ip, gpPort, "udp")})
			continue
		}
		port := ent.P
		if port == 0 {
			port = targetTCPPort(t)
		}
		if port == 0 {
			port = targetUDPPort(t)
		}
		if port <= 0 {
			rt.logf("peer %s ip=%s SKIP (no usable port)", t.Host, ip)
			continue
		}
		proto := "udp"
		if ent.K == "t" || (ent.K == "" && targetHasTCP(t)) {
			proto = "tcp"
		}
		items = append(items, BatchItem{Target: t, Name: name,
			Block: RenderBlock(tmpl["plain"], name, ip, port, proto)})
	}
	if len(items) == 0 {
		rt.logf("batch: no peer blocks fetched (%d targets) -> sleep", len(targets))
		sleepUnlessOneShot(cfg, rt, time.Duration(cfg.LoadSleep)*time.Second)
		return
	}

	_ = os.MkdirAll(cfg.WorkDir, 0o755)
	cfgPath := filepath.Join(cfg.WorkDir, "speed.yaml")
	logPath := filepath.Join(cfg.WorkDir, "mihomo.log")
	cfgItems := make([]CfgItem, 0, len(items))
	for _, it := range items {
		cfgItems = append(cfgItems, CfgItem{Name: it.Name, Block: it.Block})
	}
	if err := os.WriteFile(cfgPath, []byte(BuildCfg(cfgItems, cfg.BasePort)), 0o644); err != nil {
		rt.logf("mihomo start FAILED (%d nodes): %v", len(items), err)
		return
	}

	proc, errText := StartMihomo(ctx, cfg, rt, cfgPath, logPath)
	if proc == nil {
		rt.logf("mihomo start FAILED (%d nodes): %s", len(items), errText)
		sleepUnlessOneShot(cfg, rt, time.Duration(cfg.LoadSleep)*time.Second)
		return
	}
	ok, failed := 0, 0
	runCtx, cancel := context.WithCancel(ctx)
	type measOut struct {
		item BatchItem
		res  Result
	}
	out := make(chan measOut, len(items))
	sem := make(chan struct{}, maxInt(1, cfg.Parallel))
	var wg sync.WaitGroup
	for i, it := range items {
		wg.Add(1)
		go func(i int, it BatchItem) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-runCtx.Done():
				return
			}
			defer func() { <-sem }()
			if runCtx.Err() != nil {
				return
			}
			res := MeasureNode(runCtx, rt, cfg, cfg.BasePort+i)
			out <- measOut{item: it, res: res}
		}(i, it)
	}

collect:
	for range items {
		select {
		case <-ctx.Done():
			cancel()
			break collect
		case o := <-out:
			t := o.item.Target
			res := o.res
			if err := db.WriteSpeedAlpha(t.Host, res, rt.now(), cfg.UAlpha); err != nil {
				failed++
				rt.logf("WARN write %s failed: %T: %s", t.Host, err, truncate(err.Error(), 120))
				continue
			}
			var spEWMA, spN, aliveLong any
			_ = db.db.QueryRow("SELECT sp_ewma, sp_n, alive_long FROM nodes WHERE host=?", t.Host).
				Scan(&spEWMA, &spN, &aliveLong)
			if !res.OK {
				failed++
				rt.logf("node host=%s ip=%s stage1=FAIL -> sp=-1 sp_fail+1 failed_blocks=%d%s",
					t.Host, t.IP, res.Retries, timedOutSuffix(res.TimedOut))
				continue
			}
			ok++
			median := 0.0
			if res.Median != nil {
				median = *res.Median
			}
			rt.logf("node host=%s ip=%s median=%.2fMbps ewma=%.2f n=%d u_ok=1 samples=%s%s",
				t.Host, t.IP, median, anyFloat(spEWMA), anyInt(spN),
				formatSamples(res.Samples), timedOutSuffix(res.TimedOut))
		}
	}
	cancel()
	StopMihomo(proc)
	wg.Wait()

	wall := time.Since(start).Seconds()
	rate := 0.0
	if wall != 0 {
		rate = float64(len(items)) / wall * 60
	}
	rt.logf("batch done nodes=%d ok=%d fail=%d wall=%.1fs rate=%.2f nodes/min",
		len(items), ok, failed, wall, rate)
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func timedOutSuffix(t bool) string {
	if t {
		return " timed_out=1"
	}
	return ""
}

func formatSamples(samples []float64) string {
	parts := make([]string, len(samples))
	for i, s := range samples {
		parts[i] = fmt.Sprintf("%.2f", s)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func anyFloat(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int64:
		return float64(x)
	}
	return 0
}

func anyInt(v any) int {
	switch x := v.(type) {
	case int64:
		return int(x)
	case float64:
		return int(x)
	}
	return 0
}
