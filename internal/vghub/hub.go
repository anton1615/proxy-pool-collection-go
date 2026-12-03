package vghub

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// RoundOptions are the live script's one-shot flags.
type RoundOptions struct {
	NoProbe   bool
	NoPublish bool
	DryRun    bool
	ReImport  bool
}

// ensureDirs creates the state tree and returns the base dir's owner.
func (c Config) ensureDirs() (int, int, error) {
	_, statErr := os.Stat(c.Base)
	made := os.IsNotExist(statErr)
	if err := os.MkdirAll(c.Base, 0o755); err != nil {
		return -1, -1, err
	}
	for _, dir := range []string{c.InboxDir, c.PublishDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return -1, -1, err
		}
	}
	if made && os.Geteuid() == 0 {
		if u, err := user.Lookup("ubuntu"); err == nil {
			uid, _ := strconv.Atoi(u.Uid)
			gid, _ := strconv.Atoi(u.Gid)
			_ = os.Chown(c.Base, uid, gid)
			_ = os.Chown(c.InboxDir, uid, gid)
			_ = os.Chown(c.PublishDir, uid, gid)
		}
	}
	st, err := os.Stat(c.Base)
	if err != nil {
		return -1, -1, err
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(sys.Uid), int(sys.Gid), nil
	}
	return -1, -1, nil
}

func acquireLock(path string, uid, gid int) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	if os.Geteuid() == 0 && uid >= 0 {
		_ = os.Chown(path, uid, gid)
	}
	_ = f.Truncate(0)
	_, _ = f.WriteString(strconv.Itoa(os.Getpid()) + "\n")
	return f, nil
}

// RunRound executes one collect/probe/publish cycle.
func (c Config) RunRound(opts RoundOptions) int {
	c = c.Normalize()
	started := time.Now()
	uid, gid, err := c.ensureDirs()
	if err != nil {
		c.log("FATAL ensure_dirs: %s", err)
		return 1
	}
	lock, err := acquireLock(c.LockPath, uid, gid)
	if err != nil {
		c.log("SKIP another instance already holds %s -- exiting without work", c.LockPath)
		return 0
	}
	defer lock.Close()

	db, err := OpenDB(c.DBPath, c.JournalMode)
	if err != nil {
		c.log("FATAL open_db: %s", err)
		return 1
	}
	defer func() {
		db.CheckpointWAL()
		db.Close()
	}()

	importedMarker := false
	var marker string
	if err := db.SQL().QueryRow("SELECT value FROM meta WHERE key='nodes_json_imported'").Scan(&marker); err == nil && marker != "" {
		importedMarker = true
	}
	if (!importedMarker || opts.ReImport) && fileExists(c.NodesPath) {
		day := c.Now().UTC().Format("2006-01-02")
		backup := c.NodesPath + ".bak-" + day
		if !fileExists(backup) {
			if data, err := os.ReadFile(c.NodesPath); err == nil {
				if werr := os.WriteFile(backup, data, 0o644); werr == nil {
					c.log("backup: %s -> %s", c.NodesPath, backup)
				}
			}
		}
	}
	if count, err := db.ImportNodesJSON(c.NodesPath, c.HistoryPath, opts.ReImport); err != nil {
		c.log("WARN import: %s", err)
	} else if count > 0 {
		c.log("import: nodes.json -> sqlite = %d rows (nodes.json kept as backup)", count)
	}
	nodes, err := db.LoadNodes()
	if err != nil {
		c.log("FATAL load_nodes: %s", err)
		return 1
	}
	if nodes.Len() == 0 && fileExists(c.NodesPath) {
		count, ierr := db.ImportNodesJSON(c.NodesPath, c.HistoryPath, true)
		if ierr == nil {
			nodes, _ = db.LoadNodes()
			c.log("import: safety re-import = %d rows", count)
		}
	}
	c.log("round start hosts_in_store=%d db=%s", nodes.Len(), c.DBPath)

	collected := c.Collect()
	if collected.GPCfg != nil {
		payload := jsonText(collected.GPCfg)
		if err := db.KVPut("hub:gpcfg", payload); err != nil {
			c.log("WARN gpcfg store: %s", err)
		}
		c.log("gpcfg: stored hub:gpcfg (proto=%s port=%v cipher=%s auth=%s ca=%dB user=%s)",
			strOf(collected.GPCfg["proto"]), collected.GPCfg["port"],
			strOf(collected.GPCfg["cipher"]), strOf(collected.GPCfg["auth"]),
			len(strOf(collected.GPCfg["ca"])), yesNo(strOf(collected.GPCfg["username"]) != ""))
	} else {
		c.log("gpcfg: vpngpcfg/userpassgp incomplete or unavailable -> hub:gpcfg unchanged")
	}

	stamp := c.nowISO()
	merged := MergeRound(collected.Records, stamp)
	ApplyCountryBackfill(merged)
	newNodes, added, updated, unchanged, missing := MergeStore(nodes, merged, stamp)

	gpPort := int(toInt(collected.GPCfg["port"], int64(c.GPDefaultPort)))
	if gpPort == 0 {
		gpPort = c.GPDefaultPort
	}
	aliveStore := 0
	probeInfo := map[string]any{
		"total": 0, "tcp": 0, "udp": 0, "seconds": 0.0,
		"concurrency": 0, "timeout": 0.0,
	}
	if opts.NoProbe {
		for _, n := range newNodes.m {
			if toInt(n["alive"], 0) == 1 {
				aliveStore++
			}
		}
		c.log("probe: skipped (--no-probe); using stored alive flags (alive=%d)", aliveStore)
	} else {
		results, elapsed, concurrency, timeout, counts := c.RunProbes(newNodes, gpPort)
		ApplyProbeResults(newNodes, results, stamp)
		aliveStore = 0
		for _, n := range newNodes.m {
			if toInt(n["alive"], 0) == 1 {
				aliveStore++
			}
		}
		probeInfo = map[string]any{
			"total": counts.Total, "tcp": counts.TCP, "udp": counts.UDP,
			"seconds": round2(elapsed), "concurrency": concurrency, "timeout": timeout,
			"tier1": counts.Tier1, "tier2_total": counts.Tier2Total,
			"tier2_slice": counts.Tier2Slice, "guard": counts.Guard,
			"obs_timeout": counts.ObsTimeout, "deadline": counts.Deadline,
			"unfinished": counts.Unfinished,
		}
		c.log("probe done wall=%.2fs targets=%d (tcp=%d udp=%d tier1=%d tier2_slice=%d/%d"+
			" guard=%s obs_timeout=%d unfinished=%d deadline=%.0fs) alive=%d/%d"+
			" concurrency=%d timeout<=%.1fs", elapsed, counts.Total, counts.TCP, counts.UDP,
			counts.Tier1, counts.Tier2Slice, counts.Tier2Total, counts.Guard,
			counts.ObsTimeout, counts.Unfinished, counts.Deadline, aliveStore, counts.Total,
			concurrency, timeout)
	}

	qmap := BuildRiskMap(newNodes)
	vetoedStore := 0
	spStore, spOK, spBad := 0, 0, 0
	for _, n := range newNodes.m {
		if toInt(n["veto"], 0) == 1 {
			vetoedStore++
		}
		if toInt(n["sp_n"], 0) > 0 && n["sp_ewma"] != nil {
			spStore++
		}
		v := toFloat(n["sp_ewma"], 0)
		if v > 0 {
			spOK++
		}
		if v < 0 {
			spBad++
		}
	}
	spUnknown := newNodes.Len() - spOK - spBad
	if spUnknown < 0 {
		spUnknown = 0
	}
	c.log("quality: daemon-owned with_q=%d vetoed=%d speed_measured=%d", len(qmap), vetoedStore, spStore)

	if err := db.SaveNodes(newNodes, c.SaveChunk); err != nil {
		c.log("FATAL save_nodes: %s", err)
		return 1
	}
	live, withPort := CountLive(newNodes), CountWithPort(newNodes)

	publishMax := envInt("PUBLISH_MAX", c.PublishMaxDefault, 1, 1_000_000)
	nowMs := c.Now().UnixMilli()
	pubNodes, pubCounts := c.BuildNodesDoc(newNodes, qmap, stamp, nowMs, publishMax, gpPort, true)
	aliveNodes, _ := c.BuildNodesDoc(newNodes, qmap, stamp, nowMs, 1_000_000, gpPort, false)
	bySource := map[string]int{}
	for _, name := range SourceOrder {
		bySource[name] = collected.Stats[name].Count
	}
	nodesDoc := map[string]any{
		"schema":           SchemaVersion,
		"updated_at":       stamp,
		"total":            len(pubNodes),
		"live":             pubCounts.Live,
		"with_port":        pubCounts.WithPort,
		"with_sp":          pubCounts.WithSP,
		"vetoed":           pubCounts.Vetoed,
		"by_source":        bySource,
		"stored":           newNodes.Len(),
		"stored_live":      live,
		"stored_with_port": withPort,
		"nodes":            pubNodes,
	}
	if pubCounts.Truncated > 0 {
		c.log("publish: truncated %d alive node(s) beyond PUBLISH_MAX=%d (kept top by our score/sessions/speed)",
			pubCounts.Truncated, publishMax)
	}

	prevPublished := c.ReadPrevPublished()
	shrink := c.ShrinkGuard(prevPublished, len(pubNodes))
	if shrink {
		c.log("publish: WARNING skipped shrink guard: this round=%d < %.0f%% of last published=%d"+
			" -> keeping previous hub:nodes (NOT overwriting)", len(pubNodes), c.ShrinkRatio*100, prevPublished)
	}

	qualityRows, qerr := db.LoadQuality()
	if qerr != nil {
		c.log("WARN load_quality: %s", qerr)
	}
	qualityDoc := map[string]any{}
	for ip, rec := range qualityRows {
		qualityDoc[ip] = map[string]any{"q": rec.Q, "ts": rec.TS, "scam": rec.Scam, "sts": rec.STS}
	}
	gpcfgPayload, gpcfgPresent, _ := db.KVGet("hub:gpcfg")

	duration := round2(time.Since(started).Seconds())
	errors := make([]string, 0)
	for _, name := range SourceOrder {
		if e := collected.Stats[name].Error; e != nil {
			errors = append(errors, name+": "+*e)
		}
	}
	runEntry := RunEntry{
		At: stamp, DurationS: duration, Added: int64(added), Updated: int64(updated),
		Unchanged: int64(unchanged), Missing: int64(missing), Total: int64(newNodes.Len()),
		Alive: int64(aliveStore), Errors: errors,
	}
	if err := db.InsertRun(runEntry); err != nil {
		c.log("WARN insert_run: %s", err)
	}
	runsAll, rerr := db.LoadRuns(maxInt(RunsInStats, RunsInHistory))
	if rerr != nil {
		c.log("WARN load_runs: %s", rerr)
	}
	proxyToday, _ := db.CounterMeta("pc_calls", c.Now())
	scamToday, _ := db.CounterMeta("sa_calls", c.Now())
	statsNodes := runsAll
	if len(statsNodes) > RunsInStats {
		statsNodes = statsNodes[len(statsNodes)-RunsInStats:]
	}
	stats := c.BuildStats(newNodes, collected.Stats, statsNodes, duration, live, withPort,
		map[string]any{
			"alive":                  aliveStore,
			"published":              len(pubNodes),
			"publish_max":            publishMax,
			"published_truncated":    pubCounts.Truncated,
			"stale_alive":            pubCounts.Stale,
			"alive_candidates":       pubCounts.AliveCandidates,
			"alive_published":        pubCounts.Live,
			"vetoed":                 pubCounts.Vetoed,
			"vetoed_store":           vetoedStore,
			"sp_coverage":            pubCounts.WithSP,
			"sp_ok":                  spOK,
			"sp_bad":                 spBad,
			"sp_unknown":             spUnknown,
			"sp_unverified":          pubCounts.Unverified,
			"q_coverage":             len(qmap),
			"proxycheck_today":       proxyToday,
			"scamalytics_today":      scamToday,
			"publish_skipped_shrink": shrink,
			"prev_published":         prevPublished,
			"publish_window_factor":  c.PublishWindowFactor,
			"probe":                  probeInfo,
			"gpcfg_present":          gpcfgPresent,
			"publish_warning":        len(pubNodes) > c.PublishWarnAbove,
		})
	if len(pubNodes) > c.PublishWarnAbove {
		c.log("publish: WARNING published=%d > %d, payload ~%.2f MB -- approaching the serving "+
			"worker's 10ms CPU ceiling; consider lowering PUBLISH_MAX or trimming by score",
			len(pubNodes), c.PublishWarnAbove, float64(jsonLen(nodesDoc))/1048576.0)
	}

	historyRuns := runsAll
	if len(historyRuns) > RunsInHistory {
		historyRuns = historyRuns[len(historyRuns)-RunsInHistory:]
	}
	historyPayload := map[string]any{"runs": historyRuns}
	storePayload := map[string]any{"schema": SchemaVersion, "updated_at": stamp, "nodes": newNodes.Map()}
	if err := AtomicWriteJSON(c.NodesPath, storePayload, uid, gid); err != nil {
		c.log("WARN write nodes.json: %s", err)
	}
	if err := AtomicWriteJSON(c.HistoryPath, historyPayload, uid, gid); err != nil {
		c.log("WARN write history.json: %s", err)
	}
	if err := AtomicWriteJSON(c.StatsPath, stats, uid, gid); err != nil {
		c.log("WARN write stats.json: %s", err)
	}
	if err := os.MkdirAll(c.PublishDir, 0o755); err != nil {
		c.log("FATAL publish dir: %s", err)
		return 1
	}
	if shrink {
		c.log("publish: hub-nodes.json left untouched (shrink guard)")
	} else if err := AtomicWriteJSON(filepath.Join(c.PublishDir, "hub-nodes.json"), nodesDoc, uid, gid); err != nil {
		c.log("WARN write hub-nodes.json: %s", err)
	}
	aliveDoc := map[string]any{"schema": SchemaVersion, "updated_at": stamp,
		"total": len(aliveNodes), "nodes": aliveNodes}
	if err := AtomicWriteJSON(filepath.Join(c.PublishDir, "hub-stats.json"), stats, uid, gid); err != nil {
		c.log("WARN write hub-stats.json: %s", err)
	}
	if err := AtomicWriteJSON(filepath.Join(c.PublishDir, "alive-nodes.json"), aliveDoc, uid, gid); err != nil {
		c.log("WARN write alive-nodes.json: %s", err)
	}
	if err := AtomicWriteJSON(filepath.Join(c.PublishDir, "hub-quality.json"), qualityDoc, uid, gid); err != nil {
		c.log("WARN write hub-quality.json: %s", err)
	}
	if gpcfgPayload != "" {
		if err := AtomicWriteBytes(filepath.Join(c.PublishDir, "hub-gpcfg.json"),
			[]byte(gpcfgPayload), uid, gid); err != nil {
			c.log("WARN write hub-gpcfg.json: %s", err)
		}
	} else {
		c.log("publish: no hub:gpcfg in store -> hub-gpcfg.json not written")
	}

	for _, item := range PublishFiles {
		path := filepath.Join(c.PublishDir, item.file)
		if st, err := os.Stat(path); err == nil {
			c.log("publish: %-14s %-18s %d bytes", item.key, item.file, st.Size())
		} else {
			c.log("publish: %-14s %-18s (absent)", item.key, item.file)
		}
	}
	if opts.NoPublish {
		c.log("publish: --no-publish -> local files only (no KV push)")
	} else {
		c.PushKV(opts.DryRun)
	}
	c.log("round done duration=%vs downloaded=%dB nodes=%d added=%d updated=%d unchanged=%d "+
		"missing=%d alive=%d published=%d live=%d with_port=%d probe_wall=%.2fs "+
		"skipped_shrink=%v errors=%d", duration, collected.Bytes, newNodes.Len(), added,
		updated, unchanged, missing, aliveStore, len(pubNodes), live, withPort,
		toFloat(probeInfo["seconds"], 0), shrink, len(errors))
	return 0
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

func jsonLen(v any) int {
	return len(jsonText(v))
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// Main is the package CLI entry point (ppc vpngate-hub calls this).
func Main(args []string, cfg Config) int {
	cfg = cfg.Normalize()
	fs := flag.NewFlagSet("vpngate-hub", flag.ContinueOnError)
	fs.SetOutput(cfg.Stderr)
	once := fs.Bool("once", false, "run a single round and exit (default)")
	noProbe := fs.Bool("no-probe", false, "skip the liveness probe")
	noPublish := fs.Bool("no-publish", false, "write publish files but do not push to Cloudflare KV")
	dryRun := fs.Bool("dry-run", false, "print the KV keys/bytes that would be PUT instead of pushing")
	verifyToken := fs.Bool("verify-token", false, "verify the Cloudflare API token from cf.env and exit")
	reImport := fs.Bool("re-import", false, "force re-import of nodes.json into SQLite")
	probeTest := fs.Bool("probe-test", false, "probe the known-alive/dead targets and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_ = once
	if os.Getenv("HUB_DRY_RUN") == "1" {
		*dryRun = true
	}
	if os.Getenv("HUB_NO_PUBLISH") == "1" {
		*noPublish = true
	}
	if os.Getenv("HUB_NO_PROBE") == "1" {
		*noProbe = true
	}
	if *probeTest {
		return cfg.ProbeTest()
	}
	if *verifyToken {
		return cfg.VerifyTokenCmd()
	}
	return cfg.RunRound(RoundOptions{NoProbe: *noProbe, NoPublish: *noPublish,
		DryRun: *dryRun, ReImport: *reImport})
}

// Run is a convenience wrapper for callers that hold only args.
func Run(args []string, stdout, stderr io.Writer) int {
	cfg := Defaults()
	cfg.Stdout = stdout
	cfg.Stderr = stderr
	cfg.Logf = func(line string) { fmt.Fprintln(stdout, line) }
	return Main(args, cfg)
}
