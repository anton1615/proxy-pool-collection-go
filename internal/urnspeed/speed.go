package urnspeed

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/anton1615/proxy-pool-collection-go/internal/store"
	"github.com/anton1615/proxy-pool-collection-go/internal/urnhub"
)

// Runner owns one speed daemon's DB handle, slots and account pool.
type Runner struct {
	cfg   *Config
	db    *store.DB
	sess  *sessions
	acct  *accounts
	slots chan int
}

// New opens hub.sqlite (creating the exact schema) and prepares the pool.
func New(cfg *Config) (*Runner, error) {
	cfg.normalize()
	db, err := urnhub.OpenDB(cfg.DBPath)
	if err != nil {
		return nil, err
	}
	r := &Runner{
		cfg:   cfg,
		db:    db,
		sess:  loadSessions(cfg, db),
		slots: make(chan int, cfg.Workers),
	}
	r.acct = newAccounts(cfg, db, r.sess)
	for i := range cfg.Workers {
		r.slots <- cfg.PortBase + i
	}
	return r, nil
}

// Close releases the DB handle.
func (r *Runner) Close() error { return r.db.Close() }

// FreePorts kills stale adapters from a previous killed run, which would keep
// the listen port and make every provider look dead. Match is the same
// address+provider-id pattern the Python daemon uses.
func (r *Runner) FreePorts() {
	for i := range r.cfg.Workers {
		addr := fmt.Sprintf("127.0.0.1:%d", r.cfg.PortBase+i)
		_ = exec.Command("pkill", "-f", addr+" --provider-id").Run()
	}
	r.cfg.Sleep(200 * time.Millisecond)
}

func (r *Runner) fail(clientID string, now float64) error {
	return r.db.Do(func(conn *sql.DB) error {
		_, err := conn.Exec(
			"UPDATE providers SET sp_fail=sp_fail+1, sp_ts=?, alive=0 WHERE client_id=?",
			now, clientID)
		return err
	})
}

// exitQuality returns (ip, risk) and caches the per-IP answer for ExitTTL.
func (r *Runner) exitQuality(port int) (string, int, bool) {
	info, ok := r.cfg.Exit(port)
	if !ok || info.IP == "" {
		return "", 0, false
	}
	now := float64(r.cfg.Now().UnixNano()) / 1e9
	var cachedRisk int
	var cachedTS float64
	var found bool
	err := r.db.Do(func(conn *sql.DB) error {
		var risk sql.NullInt64
		var ts sql.NullFloat64
		err := conn.QueryRow("SELECT risk, ts FROM exits WHERE ip=?", info.IP).Scan(&risk, &ts)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		cachedRisk = int(risk.Int64)
		cachedTS = ts.Float64
		return nil
	})
	if err != nil {
		return "", 0, false
	}
	if found && now-cachedTS < r.cfg.ExitTTL.Seconds() {
		return info.IP, cachedRisk, true
	}
	risk := ExitRisk(info)
	err = r.db.Do(func(conn *sql.DB) error {
		_, err := conn.Exec(
			`INSERT INTO exits VALUES(?,?,?,?,?,?) ON CONFLICT(ip) DO UPDATE SET
			 cc=excluded.cc, isp=excluded.isp, org=excluded.org,
			 risk=excluded.risk, ts=excluded.ts`,
			info.IP, info.CountryCode, info.ISP, info.Org, risk, now)
		return err
	})
	if err != nil {
		return "", 0, false
	}
	return info.IP, risk, true
}

// ProbeProvider dials one provider and writes the result. The returned bytes
// are what the account quota really paid for.
func (r *Runner) ProbeProvider(ctx context.Context, clientID string) (string, int64) {
	port := <-r.slots
	defer func() { r.slots <- port }()

	seed, jwt, err := r.acct.pick(ctx)
	if err != nil {
		r.cfg.Log(fmt.Sprintf("  %.16s: %v", clientID, err))
		return "noaccount", 0
	}
	env := mergeEnv(os.Environ(), map[string]string{
		"USER_AUTH": seed,
		"BY_JWT":    jwt,
		"PASSWORD":  "urn-speed",
	})
	if r.cfg.EgressProxy != "" {
		env = mergeEnv(env, map[string]string{"URN_PROXY": r.cfg.EgressProxy})
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	logPath := filepath.Join(r.cfg.LogDir, fmt.Sprintf("adapter-%d.log", port))
	logOffset := fileSize(logPath)
	proc, err := r.cfg.Spawn(SpawnSpec{
		Exe:        r.cfg.Urnproxy,
		Addr:       addr,
		ProviderID: clientID,
		Env:        env,
		LogPath:    logPath,
	})
	if err != nil {
		r.cfg.Log(fmt.Sprintf("  %.16s: spawn failed: %v", clientID, err))
		return "spawn-error", 0
	}
	defer func() {
		proc.Kill()
		// Each spawn registers a URnetwork client; free networks cap at 100.
		// Remove it so the pool never fills up (urn-speed.py leaked one per test).
		if spawnClientID := lastClientID(adapterTail(logPath, logOffset)); spawnClientID != "" {
			if err := r.removeClient(jwt, spawnClientID); err != nil {
				r.cfg.Log(fmt.Sprintf("  %.16s: remove client failed: %v", clientID, err))
			}
		}
	}()

	deadline := r.cfg.Now().Add(r.cfg.ReadyTimeout)
	ready := false
	for r.cfg.Now().Before(deadline) {
		if proc.Exited() {
			break
		}
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			conn.Close()
			ready = true
			break
		}
		r.cfg.Sleep(300 * time.Millisecond)
	}
	if !ready {
		_ = r.fail(clientID, float64(r.cfg.Now().UnixNano())/1e9)
		return "noreach", r.cfg.LiveBytes
	}

	alive, rtt := r.cfg.Alive(port, 10*time.Second)
	if !alive {
		_ = r.fail(clientID, float64(r.cfg.Now().UnixNano())/1e9)
		return "dead", r.cfg.LiveBytes
	}
	exitIP, risk, ok := r.exitQuality(port)
	if !ok {
		_ = r.fail(clientID, float64(r.cfg.Now().UnixNano())/1e9)
		return "no-exit", r.cfg.LiveBytes
	}
	now := float64(r.cfg.Now().UnixNano()) / 1e9
	if r.cfg.Random() >= r.cfg.SpeedFraction {
		err := r.db.Do(func(conn *sql.DB) error {
			_, err := conn.Exec(
				`UPDATE providers SET sp_ts=?, sp_fail=0, u_ok=1, alive=1,
				     rtt_ms=?, exit_ip=? WHERE client_id=?`,
				now, rtt, exitIP, clientID)
			return err
		})
		if err != nil {
			return "dberr", r.cfg.LiveBytes
		}
		return fmt.Sprintf("live rtt=%.0fms risk=%d", rtt, risk), r.cfg.LiveBytes
	}

	mbps, used, ok := r.cfg.Measure(port)
	if !ok {
		_ = r.fail(clientID, now)
		return "nospeed", r.cfg.LiveBytes
	}
	err = r.db.Do(func(conn *sql.DB) error {
		_, err := conn.Exec(
			`UPDATE providers SET
			   sp_ewma=CASE WHEN sp_ewma IS NULL OR sp_ewma<0 THEN ?
			                ELSE 0.3*? + 0.7*sp_ewma END,
			   sp_n=sp_n+1, sp_last=?, sp_ts=?, sp_fail=0,
			   u_ok=1, alive=1, rtt_ms=?, exit_ip=?
			 WHERE client_id=?`,
			mbps, mbps, mbps, now, rtt, exitIP, clientID)
		return err
	})
	if err != nil {
		return "dberr", used
	}
	return fmt.Sprintf("ok %.1fMbps %dMB risk=%d", mbps, used/1_000_000, risk), used
}

func (r *Runner) runBatch(ctx context.Context, due []string) []result {
	results := make([]result, len(due))
	var wg sync.WaitGroup
	sem := make(chan struct{}, r.cfg.Workers)
	for i, id := range due {
		wg.Add(1)
		go func(i int, id string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			status, spent := r.ProbeProvider(ctx, id)
			results[i] = result{status: status, spent: spent}
		}(i, id)
	}
	wg.Wait()
	return results
}

type result struct {
	status string
	spent  int64
}

// Run is the resident loop.
func Run(ctx context.Context, cfg *Config) error {
	cfg.normalize()
	r, err := New(cfg)
	if err != nil {
		return err
	}
	defer r.Close()
	r.FreePorts()
	budget := "unlimited"
	if cfg.DailyGB > 0 {
		budget = fmt.Sprintf("%.0fGB/day", cfg.DailyGB)
	}
	speedSample := "off"
	if cfg.SpeedFraction > 0 {
		speedSample = strconv.FormatFloat(cfg.SpeedFraction, 'g', -1, 64)
	}
	cfg.Log(fmt.Sprintf("speed daemon up: workers=%d budget=%s egress=%s speed_sample=%s",
		cfg.Workers, budget, orDirect(cfg.EgressProxy), speedSample))

	for {
		if ctx.Err() != nil {
			return nil
		}
		load, err := cfg.LoadAvg()
		if err == nil && load > cfg.LoadLimit {
			cfg.Log(fmt.Sprintf("load %v > %v, idling", load, cfg.LoadLimit))
			if !sleepCtx(ctx, 120*time.Second) {
				return nil
			}
			continue
		}
		day := cfg.Now().UTC().Format("2006-01-02")
		used := int64(0)
		if raw, ok, err := metaGet(r.db, "bytes:"+day); err == nil && ok {
			used, _ = strconv.ParseInt(raw, 10, 64)
		}
		if cfg.DailyGB > 0 && float64(used) > cfg.DailyGB*1e9 {
			cfg.Log(fmt.Sprintf("daily budget %.0fGB reached, idling", float64(used)/1e9))
			if !sleepCtx(ctx, 600*time.Second) {
				return nil
			}
			continue
		}
		due, err := pickDue(r.db, cfg.Batch, cfg.Now(), cfg.RoundSlack, cfg.FailMax, cfg.FailCooldown)
		if err != nil {
			cfg.Log(fmt.Sprintf("cycle failed: %v", err))
			if !sleepCtx(ctx, 60*time.Second) {
				return nil
			}
			continue
		}
		if len(due) == 0 {
			if !sleepCtx(ctx, 300*time.Second) {
				return nil
			}
			continue
		}
		if err := r.sess.save(); err != nil {
			cfg.Log(fmt.Sprintf("jwt cache save: %v", err))
		}
		results := r.runBatch(ctx, due)
		okN := 0
		statuses := make([]string, len(results))
		for i, res := range results {
			used += res.spent
			statuses[i] = res.status
			if strings.HasPrefix(res.status, "ok") || strings.HasPrefix(res.status, "live") {
				okN++
			}
		}
		if err := metaSet(r.db, "bytes:"+day, strconv.FormatInt(used, 10)); err != nil {
			cfg.Log(fmt.Sprintf("bytes meta: %v", err))
		}
		cfg.Log(fmt.Sprintf("batch: %d/%d ok-or-live; day %.2fGB/%s | %s",
			okN, len(due), float64(used)/1e9, budget, joinStatuses(statuses)))
	}
}

func joinStatuses(st []string) string {
	out := ""
	for i, s := range st {
		if i > 0 {
			out += "; "
		}
		out += s
	}
	return out
}

func orDirect(s string) string {
	if s == "" {
		return "direct"
	}
	return s
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// clientIDMarker is urnproxy's line after /network/auth-client succeeds.
const clientIDMarker = "my clientID: "

func fileSize(path string) int64 {
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return fi.Size()
}

// adapterTail reads only the log bytes written since offset, so a client id
// left by an earlier probe on the same port is never reused.
func adapterTail(path string, offset int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(f, 256<<10))
	if err != nil {
		return ""
	}
	return string(b)
}

// lastClientID returns the last client id urnproxy logged, or "".
func lastClientID(log string) string {
	id := ""
	for {
		i := strings.Index(log, clientIDMarker)
		if i < 0 {
			return id
		}
		log = log[i+len(clientIDMarker):]
		if fields := strings.Fields(log); len(fields) > 0 {
			id = fields[0]
		}
	}
}

// removeClient releases the URnetwork client slot a finished probe held.
func (r *Runner) removeClient(jwt, clientID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	body, err := json.Marshal(map[string]string{"client_id": clientID})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		r.cfg.APIBase+"/network/remove-client", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+jwt)
	resp, err := r.cfg.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("urnspeed: remove-client HTTP %s", resp.Status)
	}
	return nil
}

// mergeEnv overrides keys in base, keeping a single entry per key.
func mergeEnv(base []string, kv map[string]string) []string {
	out := make([]string, 0, len(base)+len(kv))
	seen := make(map[string]bool, len(base)+len(kv))
	for _, ent := range base {
		key := ent
		if i := strings.IndexByte(ent, '='); i >= 0 {
			key = ent[:i]
		}
		if _, override := kv[key]; override || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ent)
	}
	for k, v := range kv {
		out = append(out, k+"="+v)
	}
	return out
}
