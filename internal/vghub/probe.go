package vghub

import (
	"context"
	"crypto/rand"
	"fmt"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// probeTarget is one liveness candidate: TCP connect or OpenVPN UDP hard reset.
type probeTarget struct {
	host    string
	kind    string // "tcp" | "udp"
	ip      string
	port    int
	timeout float64
}

type probeResult struct {
	ok  bool
	rtt int64
}

// ProbeCounts mirrors the live probe_info counters.
type ProbeCounts struct {
	Total              int
	TCP                int
	UDP                int
	Tier1              int
	Tier2Total         int
	Tier2Slice         int
	Guard              string
	Deadline           float64
	Unfinished         int
	ObsTimeout         int
	Confirm            int
	ConfirmRevived     int
	ConfirmConcurrency int
	ConfirmUnfinished  int
}

func (c Config) nodeTimeout(n Node, base float64) float64 {
	failRun := toInt(n["fail_run"], 0)
	if failRun < int64(c.ProbeFailObs) {
		return base
	}
	if (failRun-int64(c.ProbeFailObs))%int64(c.ProbeObsFullEvery) == 0 {
		return base
	}
	if c.ProbeTimeoutCheap < base {
		return c.ProbeTimeoutCheap
	}
	return base
}

// ProbeTargets splits the store into the every-round Tier1 set and the
// oldest-first Tier2 tail. No node is ever dropped.
func (c Config) ProbeTargets(nodes *Nodes, gpPort int, tailLimit int, baseTimeout float64) (tier1, tier2 []probeTarget, tail int) {
	if tailLimit <= 0 {
		tailLimit = envInt("PROBE_TAIL", c.ProbeTailDefault, 0, 1_000_000)
	}
	if baseTimeout <= 0 {
		baseTimeout = c.ProbeTimeoutDefault
	}
	nowMs := c.Now().UnixMilli()
	freshMs := int64(c.ProbeTier1FreshS) * 1000
	type aged struct {
		ms int64
		t  probeTarget
	}
	var tailEntries []aged
	for _, host := range nodes.order {
		n := nodes.m[host]
		ip := strings.TrimSpace(strOf(n["ip"]))
		if ip == "" {
			continue
		}
		tcp := toInt(n["tcp_port"], 0)
		udp := toInt(n["udp_port"], 0)
		gp := toInt(n["gp"], 0) != 0
		if !gp {
			for _, s := range toStrings(n["sources"]) {
				if s == "giamping_gp" {
					gp = true
					break
				}
			}
		}
		var entry probeTarget
		timeout := c.nodeTimeout(n, baseTimeout)
		switch {
		case tcp > 0:
			entry = probeTarget{host: host, kind: "tcp", ip: ip, port: int(tcp), timeout: timeout}
		case gp || udp > 0:
			port := int(udp)
			if gp {
				port = gpPort
			}
			entry = probeTarget{host: host, kind: "udp", ip: ip, port: port, timeout: timeout}
		default:
			entry = probeTarget{host: host, kind: "tcp", ip: ip, port: c.ProbeFallbackPort, timeout: timeout}
		}
		lastOK := isoToMillis(n["last_ok"])
		never := strOf(n["last_probe_ts"]) == ""
		if toInt(n["alive"], 0) == 1 || never || (lastOK != 0 && nowMs-lastOK < freshMs) {
			tier1 = append(tier1, entry)
		} else {
			tailEntries = append(tailEntries, aged{ms: isoToMillis(n["last_probe_ts"]), t: entry})
		}
	}
	sort.SliceStable(tailEntries, func(i, j int) bool { return tailEntries[i].ms < tailEntries[j].ms })
	tier2 = make([]probeTarget, len(tailEntries))
	for i := range tailEntries {
		tier2[i] = tailEntries[i].t
	}
	return tier1, tier2, tailLimit
}

func ovpnHardReset() []byte {
	var sid [8]byte
	_, _ = rand.Read(sid[:])
	out := make([]byte, 0, 13)
	out = append(out, 0x38)
	out = append(out, sid[:]...)
	out = append(out, 0, 0, 0, 0, 0)
	return out
}

func probeTCP(ctx context.Context, ip string, port int, timeout float64) (bool, int64) {
	d := net.Dialer{Timeout: time.Duration(timeout * float64(time.Second))}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return false, 0
	}
	rtt := time.Since(start).Milliseconds()
	conn.Close()
	return true, rtt
}

func probeUDP(ctx context.Context, ip string, port int, timeout float64) (bool, int64) {
	d := net.Dialer{Timeout: time.Duration(timeout * float64(time.Second))}
	conn, err := d.DialContext(ctx, "udp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return false, 0
	}
	defer conn.Close()
	start := time.Now()
	deadline := start.Add(time.Duration(timeout * float64(time.Second)))
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(ovpnHardReset()); err != nil {
		return false, 0
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return false, 0
	}
	return true, time.Since(start).Milliseconds()
}

func runProbesAsync(targets []probeTarget, concurrency int, deadline float64) (map[string]probeResult, int) {
	if len(targets) == 0 {
		return map[string]probeResult{}, 0
	}
	if concurrency < 1 {
		concurrency = 1
	}
	ctx := context.Background()
	cancel := func() {}
	if deadline > 0 {
		ctx, cancel = context.WithTimeout(ctx, time.Duration(deadline*float64(time.Second)))
	}
	defer cancel()
	sem := make(chan struct{}, concurrency)
	var mu sync.Mutex
	results := map[string]probeResult{}
	var wg sync.WaitGroup
	for _, target := range targets {
		wg.Add(1)
		go func(t probeTarget) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var ok bool
			var rtt int64
			if t.kind == "udp" {
				ok, rtt = probeUDP(ctx, t.ip, t.port, t.timeout)
			} else {
				ok, rtt = probeTCP(ctx, t.ip, t.port, t.timeout)
			}
			if ctx.Err() != nil {
				return // cancelled at the deadline: leave node state as-is
			}
			mu.Lock()
			results[t.host] = probeResult{ok: ok, rtt: rtt}
			mu.Unlock()
		}(target)
	}
	wg.Wait()
	return results, len(targets) - len(results)
}

// ScaleGuard keeps the worst-case wall clock under SCALE_GUARD_SECONDS.
func ScaleGuard(c Config, tier1, tier2 []probeTarget, concurrency, tailLimit int) (targets []probeTarget, outConc int, maxT float64, guard string, sliceN int) {
	guard = "none"
	sliceN = len(tier2)
	if tailLimit < sliceN {
		sliceN = tailLimit
	}
	if sliceN < 0 {
		sliceN = 0
	}
	total := func(n int) float64 {
		sum := 0.0
		for _, t := range tier1 {
			sum += t.timeout
		}
		upto := n
		if upto > len(tier2) {
			upto = len(tier2)
		}
		for i := range upto {
			sum += tier2[i].timeout
		}
		return sum
	}
	est := 0.0
	if concurrency > 0 {
		est = total(sliceN) / float64(concurrency)
	}
	if est > c.ScaleGuardSeconds {
		guard = "level1"
		for sliceN > 0 && est > c.ScaleGuardSeconds {
			sliceN /= 2
			est = total(sliceN) / float64(concurrency)
		}
	}
	if est > c.ScaleGuardSeconds {
		guard = "level2"
		need := int(total(sliceN)/c.ScaleGuardSeconds) + 1
		if need > concurrency {
			concurrency = need
		}
		if concurrency > c.ProbeConcurrencyGuardMax {
			concurrency = c.ProbeConcurrencyGuardMax
		}
		est = total(sliceN) / float64(concurrency)
	}
	if est > c.ScaleGuardSeconds {
		guard = "level3"
		factor := c.ScaleGuardSeconds * float64(concurrency) / math.Max(total(sliceN), 1e-9)
		for i := range tier1 {
			if v := tier1[i].timeout * factor; v > c.ProbeTimeoutMin {
				tier1[i].timeout = v
			} else {
				tier1[i].timeout = c.ProbeTimeoutMin
			}
		}
		for i := range tier2 {
			if v := tier2[i].timeout * factor; v > c.ProbeTimeoutMin {
				tier2[i].timeout = v
			} else {
				tier2[i].timeout = c.ProbeTimeoutMin
			}
		}
		est = total(sliceN) / float64(concurrency)
	}
	targets = append(targets, tier1...)
	end := sliceN
	if end > len(tier2) {
		end = len(tier2)
	}
	targets = append(targets, tier2[:end]...)
	for _, t := range targets {
		if t.timeout > maxT {
			maxT = t.timeout
		}
	}
	return targets, concurrency, maxT, guard, sliceN
}

// RunProbes runs the wide sweep and the low-concurrency Tier1 confirm phase.
func (c Config) RunProbes(nodes *Nodes, gpPort int) (map[string]probeResult, float64, int, float64, ProbeCounts) {
	concurrency := envInt("PROBE_CONCURRENCY", c.ProbeConcurrencyDefault, 1, c.ProbeConcurrencyMax)
	baseTimeout := envFloat("PROBE_TIMEOUT", c.ProbeTimeoutDefault, 0.2, 30.0)
	deadline := envFloat("PROBE_DEADLINE", c.ProbeDeadlineDefault, 0.0, 3600.0)
	tier1, tier2, tailLimit := c.ProbeTargets(nodes, gpPort, 0, baseTimeout)
	targets, concurrency, maxT, guard, sliceN := ScaleGuard(c, tier1, tier2, concurrency, tailLimit)
	counts := ProbeCounts{Total: len(targets), Tier1: len(tier1), Tier2Total: len(tier2),
		Tier2Slice: sliceN, Guard: guard, Deadline: deadline}
	for _, t := range targets {
		if t.kind == "udp" {
			counts.UDP++
		} else {
			counts.TCP++
		}
		if t.timeout < baseTimeout {
			counts.ObsTimeout++
		}
	}
	started := time.Now()
	c.log("Tier1=%d Tier2(total)=%d Tier2(slice)=%d guard=%s c=%d t<=%.2fs",
		len(tier1), len(tier2), sliceN, guard, concurrency, maxT)
	results, unfinished := runProbesAsync(targets, concurrency, deadline)
	elapsed := time.Since(started).Seconds()
	counts.Unfinished = unfinished
	if unfinished > 0 {
		c.log("probe: WARNING deadline %.0fs hit -> %d/%d targets unfinished, publishing partial results",
			deadline, unfinished, len(targets))
	}

	tier1Hosts := map[string]bool{}
	for _, t := range tier1 {
		tier1Hosts[t.host] = true
	}
	wasAlive := func(host string) bool {
		n, ok := nodes.Get(host)
		return ok && toInt(n["alive"], 0) == 1
	}
	confirm := make([]probeTarget, 0)
	for _, t := range targets {
		if !tier1Hosts[t.host] {
			continue
		}
		if r, ok := results[t.host]; ok && r.ok {
			continue
		}
		confirm = append(confirm, t)
	}
	sort.SliceStable(confirm, func(i, j int) bool {
		ai, aj := 0, 0
		if !wasAlive(confirm[i].host) {
			ai = 1
		}
		if !wasAlive(confirm[j].host) {
			aj = 1
		}
		return ai < aj
	})
	if len(confirm) > 0 {
		cConc := envInt("PROBE_CONFIRM_CONC", c.ProbeConfirmConcurrency, 1, c.ProbeConcurrencyMax)
		cDeadline := envFloat("PROBE_CONFIRM_DEADLINE", c.ProbeConfirmDeadline, 0.0, 3600.0)
		roundDeadline := envFloat("PROBE_ROUND_DEADLINE", c.ProbeRoundDeadlineDefault, 0.0, 3600.0)
		if roundDeadline > 0 {
			remaining := roundDeadline - elapsed
			if remaining < 0 {
				remaining = 0
			}
			if cDeadline > remaining {
				cDeadline = remaining
			}
		}
		cStart := time.Now()
		cResults, cUnfinished := runProbesAsync(confirm, cConc, cDeadline)
		cElapsed := time.Since(cStart).Seconds()
		revived := 0
		for host, res := range cResults {
			if res.ok {
				results[host] = res
				revived++
			}
		}
		for _, t := range confirm {
			if _, ok := cResults[t.host]; !ok {
				delete(results, t.host)
			}
		}
		elapsed += cElapsed
		counts.Confirm = len(confirm)
		counts.ConfirmRevived = revived
		counts.ConfirmConcurrency = cConc
		counts.ConfirmUnfinished = cUnfinished
		c.log("probe: confirm phase c=%d over %d tier1 failures -> %d revived (%.0f s, %d unfinished)",
			cConc, len(confirm), revived, cElapsed, cUnfinished)
	}
	return results, elapsed, concurrency, maxT, counts
}

// ComputeOwnScore updates probe history and returns the 0-1000 own score.
func ComputeOwnScore(node Node, aliveNow int64) int64 {
	prevEWMA := node["alive_ewma"]
	prev := float64(aliveNow)
	if prevEWMA != nil {
		prev = toFloat(prevEWMA, float64(aliveNow))
	}
	ewma := (1.0-0.2)*prev + 0.2*float64(aliveNow)

	prevAlive := toInt(node["prev_alive"], -1)
	flap := toInt(node["flap"], 0)
	if prevAlive >= 0 && prevAlive != aliveNow {
		flap++
	}
	var streak int64
	if aliveNow != 0 {
		streak = toInt(node["streak"], 0) + 1
	}
	probeN := toInt(node["probe_n"], 0) + 1
	probeOK := toInt(node["probe_ok"], 0)
	if aliveNow != 0 {
		probeOK++
	}

	rtt := toInt(node["rtt_ms"], 0)
	rttScore := 0.5
	if rtt > 0 {
		rttScore = 1.0 - float64(rtt)/500.0
		if rttScore < 0 {
			rttScore = 0
		}
	}
	// The live scorer computes streak_norm but never applies it (u_streak is
	// weighted instead); kept to document the parity gap.
	_ = math.Min(float64(streak), 48) / 48
	uEWMA := 0.5
	if v := node["u_ewma"]; v != nil {
		uEWMA = math.Max(0, math.Min(1, toFloat(v, 0.5)))
	}
	uStreakNorm := math.Min(float64(toInt(node["u_streak"], 0)), 48) / 48
	uptime := toInt(node["uptime_days"], 0)
	uptimePrior := 0.5
	if uptime > 0 {
		uptimePrior = math.Min(float64(uptime), 90) / 90
	}
	tcpBonus := 0.0
	if toInt(node["tcp_port"], 0) > 0 {
		tcpBonus = 1.0
	}
	score01 := 0.35*uEWMA + 0.22*uStreakNorm + 0.15*rttScore +
		0.13*ewma + 0.05*uptimePrior + 0.05*tcpBonus
	uFlap := toInt(node["u_flap"], 0)
	flapForPenalty := flap
	if uFlap > flapForPenalty {
		flapForPenalty = uFlap
	}
	if flapForPenalty > 10 {
		flapForPenalty = 10
	}
	score01 -= 0.05 * float64(flapForPenalty) / 10
	if score01 < 0 {
		score01 = 0
	}
	if score01 > 1 {
		score01 = 1
	}

	node["alive_ewma"] = ewma
	node["streak"] = streak
	node["flap"] = flap
	node["probe_n"] = probeN
	node["probe_ok"] = probeOK
	node["prev_alive"] = aliveNow
	return int64(math.RoundToEven(score01 * 1000))
}

// ApplyProbeResults merges probe verdicts into the store and scores each node.
func ApplyProbeResults(nodes *Nodes, results map[string]probeResult, stamp string) int {
	alive := 0
	for host, res := range results {
		node, ok := nodes.Get(host)
		if !ok {
			continue
		}
		aliveNow := int64(0)
		if res.ok {
			aliveNow = 1
		}
		node["alive"] = aliveNow
		node["last_probe_ts"] = stamp
		node["rtt_ms"] = res.rtt
		if res.ok {
			node["last_ok"] = stamp
			node["fail_run"] = int64(0)
			alive++
		} else {
			node["fail_run"] = toInt(node["fail_run"], 0) + 1
		}
		node["score_own"] = ComputeOwnScore(node, aliveNow)
	}
	return alive
}

// ProbeTestTargets is the live feasibility harness target set.
var ProbeTestTargets = []struct {
	name string
	kind string
	ip   string
	port int
	want bool
}{
	{"gp-udp", "udp", "154.90.55.30", 443, true},
	{"gp-udp", "udp", "38.60.202.125", 443, true},
	{"gp-udp", "udp", "38.54.8.147", 443, true},
	{"gp-udp", "udp", "38.54.2.95", 443, true},
	{"tcp", "tcp", "219.100.37.108", 443, true},
	{"tcp", "tcp", "219.100.37.170", 443, true},
	{"tcp", "tcp", "38.34.239.132", 1245, true},
	{"control", "tcp", "1.2.3.4", 995, false},
}

// ProbeTest probes the known-alive/dead targets and prints the harness report.
func (c Config) ProbeTest() int {
	timeout := envFloat("PROBE_TIMEOUT", c.ProbeTimeoutDefault, 0.2, 30.0)
	targets := make([]probeTarget, 0, len(ProbeTestTargets))
	for _, t := range ProbeTestTargets {
		targets = append(targets, probeTarget{host: fmt.Sprintf("%s-%s-%d", t.kind, t.ip, t.port),
			kind: t.kind, ip: t.ip, port: t.port, timeout: timeout})
	}
	started := time.Now()
	results, _ := runProbesAsync(targets, c.ProbeConcurrencyMax, 0)
	fmt.Fprintf(c.Stdout, "PROBE-TEST (timeout=%.1fs) wall=%.2fs\n", timeout, time.Since(started).Seconds())
	failures := 0
	for i, t := range ProbeTestTargets {
		res := results[targets[i].host]
		verdict := "PASS"
		if res.ok != t.want {
			verdict = "FAIL"
			failures++
		}
		fmt.Fprintf(c.Stdout, "  %-8s %-4s %-16s:%-5d alive=%-5v rtt=%-5dms expect=%-5v %s\n",
			t.name, t.kind, t.ip, t.port, res.ok, res.rtt, t.want, verdict)
	}
	if failures == 0 {
		fmt.Fprintln(c.Stdout, "PROBE-TEST result: ALL PASS")
		return 0
	}
	fmt.Fprintf(c.Stdout, "PROBE-TEST result: %d FAILURE(S)\n", failures)
	return 1
}
