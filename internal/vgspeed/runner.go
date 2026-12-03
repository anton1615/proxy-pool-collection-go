package vgspeed

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// Run is the daemon entry point. It returns the process exit code: 0 for a
// one-shot reset/oneshot cycle and for a clean SIGTERM stop.
func Run(ctx context.Context, cfg Config) int {
	return RunWithRuntime(ctx, cfg, NewRuntime())
}

// RunWithRuntime is Run with injectable dependencies.
func RunWithRuntime(ctx context.Context, cfg Config, rt *Runtime) int {
	if rt == nil {
		rt = NewRuntime()
	}
	if rt.Logf != nil && rt.Now == nil {
		rt.Now = time.Now
	}
	if rt.Now == nil {
		rt.Now = time.Now
	}
	baseLog := rt.Logf
	if baseLog == nil {
		baseLog = func(msg string) { fmt.Fprintln(os.Stderr, msg) }
	}
	logf := func(msg string) {
		ts := rt.Now().UTC().Format("2006-01-02T15:04:05Z")
		baseLog(fmt.Sprintf("%s speed: %s", ts, msg))
	}
	rt.Logf = logf
	baseSleep := rt.Sleep
	if baseSleep != nil {
		rt.Sleep = interruptibleSleep(ctx, baseSleep)
	}
	if len(cfg.ExternalCommand) == 0 {
		cfg.ExternalCommand = StatbufPrefix()
	}

	logf(fmt.Sprintf("start db=%s mihomo=%s batch=%d peer=%s",
		cfg.DBPath, cfg.Mihomo, cfg.Batch, cfg.PeerURL))
	db, err := Open(cfg.DBPath)
	if err != nil {
		logf("ERROR open db: " + err.Error())
		return 1
	}
	defer db.Close()
	added, err := db.EnsureColumns()
	if err != nil {
		logf("ERROR ensure columns: " + err.Error())
		return 1
	}
	if len(added) > 0 {
		logf("db: added columns " + joinComma(added))
	}
	if n, err := db.ScrubScam(); err != nil {
		logf("ERROR scrub scam: " + err.Error())
		return 1
	} else if n > 0 {
		logf(fmt.Sprintf("db: scrubbed scam column on %d quality row(s) (never publish scamalytics)", n))
	}

	if cfg.ResetSP {
		nodes, verified, err := db.ResetSpeedState(rt.now(), logf)
		if err != nil {
			logf("ERROR reset: " + err.Error())
			return 1
		}
		logf(fmt.Sprintf("reset done nodes=%d verified_before=%d", nodes, verified))
		return 0
	}

	stored, err := db.Semantics()
	if err != nil {
		logf("ERROR read semantics: " + err.Error())
		return 1
	}
	if stored != SpeedSemantics {
		old := stored
		if old == "" {
			old = "(unset=old)"
		}
		logf(fmt.Sprintf("semantics changed %s -> %s : clearing speed state", old, SpeedSemantics))
		if _, _, err := db.ResetSpeedState(rt.now(), logf); err != nil {
			logf("ERROR reset semantics: " + err.Error())
			return 1
		}
	}

	pcEnv := LoadEnvFile(cfg.ProxycheckEnv)
	saEnv := LoadEnvFile(cfg.ScamalyticsEnv)
	pcState := "no(absent)"
	if pcEnv["PROXYCHECK_KEY"] != "" {
		pcState = "yes"
	}
	saState := "no(absent)"
	if saEnv["SCAMALYTICS_KEY"] != "" {
		saState = "yes"
	}
	logf(fmt.Sprintf("env proxycheck=%s scamalytics=%s", pcState, saState))

	if cfg.BackfillOnly {
		runBackfillOnly(ctx, db, cfg, rt, pcEnv, saEnv)
		logf("stop")
		return 0
	}
	for {
		if ctx.Err() != nil {
			break
		}
		oneCycle(ctx, db, cfg, rt, pcEnv, saEnv, logf)
		if cfg.OneShot {
			break
		}
	}
	logf("stop")
	return 0
}

func joinComma(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += ", "
		}
		out += p
	}
	return out
}

func sleepUnlessOneShot(cfg Config, rt *Runtime, d time.Duration) {
	if cfg.OneShot {
		return
	}
	rt.sleep(d)
}

func oneCycle(ctx context.Context, db *DB, cfg Config, rt *Runtime,
	pcEnv, saEnv map[string]string, logf func(string)) {
	load := 0.0
	if rt.LoadAvg != nil {
		load = rt.LoadAvg()
	}
	if load > cfg.LoadLimit {
		logf(fmt.Sprintf("guard: loadavg(1m)=%.2f > %.1f -> sleep %ds", load, cfg.LoadLimit, cfg.LoadSleep))
		sleepUnlessOneShot(cfg, rt, time.Duration(cfg.LoadSleep)*time.Second)
		return
	}

	if !cfg.SkipQuality {
		x4 := X4Ranges(ctx, cfg, rt, false)
		now := rt.now()
		counters := &Counters{
			PC: db.CounterGet(DayKey("pc_calls", now)),
			SA: db.CounterGet(DayKey("sa_calls", now)),
		}
		backfill, err := db.PickQualityBackfill(cfg.QBackfill, IPATTL, now)
		if err != nil {
			logf(fmt.Sprintf("WARN quality pass failed: %T: %s", err, truncate(err.Error(), 200)))
		} else if len(backfill) > 0 {
			stats := RunQuality(ctx, db, cfg, rt, backfill, x4, pcEnv, saEnv, counters)
			logf(fmt.Sprintf("quality done backfill=%d ipa=%d pc=%d sa=%d vetoed=%d x4vpn=%d x4dc=%d"+
				" updated=%d pc_today=%d sa_today=%d sa_credits=%v",
				len(backfill), stats.IPA, stats.PC, stats.SA, stats.Vetoed,
				stats.X4Vpn, stats.X4DC, stats.Updated, counters.PC, counters.SA, stats.SACredits))
		} else {
			logf("quality done backfill=0 ipa=0 pc=0 sa=0 (all alive nodes fresh)")
		}
	}

	if cfg.BackfillOnly {
		db.WALTruncate(logf)
		return
	}
	due, err := db.Due(cfg.MinAgeS, rt.now())
	if err != nil {
		logf(fmt.Sprintf("WARN due failed: %T: %s", err, truncate(err.Error(), 200)))
		return
	}
	if !due {
		logf(fmt.Sprintf("idle: oldest sp_ts < %.0fs -> sleep %ds", cfg.MinAgeS, cfg.IdleSleep))
		sleepUnlessOneShot(cfg, rt, time.Duration(cfg.IdleSleep)*time.Second)
		return
	}
	targets, err := db.PickTargetsCooldown(cfg.Batch, cfg.FailCooldownN,
		cfg.FailCooldownS, cfg.DeadCooldownS, cfg.OnlyHosts, rt.now())
	if err != nil {
		logf(fmt.Sprintf("WARN pick targets failed: %T: %s", err, truncate(err.Error(), 200)))
		return
	}
	if len(targets) == 0 {
		logf(fmt.Sprintf("idle: no alive node with an IP -> sleep %ds", cfg.IdleSleep))
		sleepUnlessOneShot(cfg, rt, time.Duration(cfg.IdleSleep)*time.Second)
		return
	}
	oldest := ""
	for _, t := range targets {
		if !t.SPTS.Valid || t.SPTS.String == "" {
			oldest = "(never)"
			break
		}
		oldest = t.SPTS.String
	}
	logf(fmt.Sprintf("cycle start targets=%d oldest_sp_ts=%s load=%.2f", len(targets), oldest, load))
	RunBatch(ctx, db, cfg, rt, targets)
	db.WALTruncate(logf)
}

func runBackfillOnly(ctx context.Context, db *DB, cfg Config, rt *Runtime,
	pcEnv, saEnv map[string]string) {
	x4 := X4Ranges(ctx, cfg, rt, false)
	now := rt.now()
	counters := &Counters{
		PC: db.CounterGet(DayKey("pc_calls", now)),
		SA: db.CounterGet(DayKey("sa_calls", now)),
	}
	for ctx.Err() == nil {
		cands, err := db.PickQualityBackfill(cfg.QBackfill, IPATTL, rt.now())
		if err != nil || len(cands) == 0 {
			rt.logf("%s", "backfill complete")
			return
		}
		st := RunQuality(ctx, db, cfg, rt, cands, x4, pcEnv, saEnv, counters)
		rt.logf("%s", fmt.Sprintf("backfill done candidates=%d ipa=%d pc=%d sa=%d vetoed=%d x4vpn=%d x4dc=%d"+
			" updated=%d pc_today=%d sa_today=%d",
			len(cands), st.IPA, st.PC, st.SA, st.Vetoed, st.X4Vpn, st.X4DC,
			st.Updated, counters.PC, counters.SA))
	}
}

// interruptibleSleep checks ctx every second so a SIGTERM does not wait out a
// 300 s load guard (the Python daemon's _sleep contract).
func interruptibleSleep(ctx context.Context, base func(time.Duration) bool) func(time.Duration) bool {
	return func(d time.Duration) bool {
		if d <= 0 {
			return true
		}
		end := time.Now().Add(d)
		for {
			select {
			case <-ctx.Done():
				return false
			default:
			}
			remaining := time.Until(end)
			if remaining <= 0 {
				return true
			}
			step := time.Second
			if remaining < step {
				step = remaining
			}
			if !base(step) {
				return false
			}
		}
	}
}

// Main is the ppc role entry point. SIGTERM/SIGINT stop the daemon in seconds.
func Main() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return Run(ctx, LoadEnv(Defaults(), os.Getenv))
}
