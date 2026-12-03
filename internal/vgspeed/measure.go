package vgspeed

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Measurement constants from the live daemon.
const (
	// SPBad is the failure sentinel stored in sp_ewma.
	SPBad = -1.0
	// CurlWriteOut is curl's per-block write-out format:
	// label code size total ttfb connects.
	CurlWriteOut = "%{http_code} %{size_download} %{time_total} %{time_starttransfer} %{num_connects}"
	// CurlLabel prefixes every --next block so a failed block cannot be
	// assigned to the wrong sample.
	CurlLabel = "S"
)

// StatbufPrefix resolves `stdbuf -o0`, which keeps curl's write-out visible
// when the child is killed at the deadline.
func StatbufPrefix() []string {
	if p, err := exec.LookPath("stdbuf"); err == nil {
		return []string{p, "-o0"}
	}
	if _, err := os.Stat("/usr/bin/stdbuf"); err == nil {
		return []string{"/usr/bin/stdbuf", "-o0"}
	}
	return nil
}

// CurlRecord is one parsed --write-out line.
type CurlRecord struct {
	Label    string
	Code     int
	Size     int
	Total    float64
	TTFB     float64
	Connects int
}

// ParseCurlLine parses "<label> <code> <size> <total> <ttfb> <connects>".
// Anything else returns nil.
func ParseCurlLine(line string) *CurlRecord {
	parts := strings.Fields(line)
	if len(parts) != 6 {
		return nil
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil {
		return nil
	}
	size, err := strconv.Atoi(parts[2])
	if err != nil {
		return nil
	}
	total, err := strconv.ParseFloat(parts[3], 64)
	if err != nil {
		return nil
	}
	ttfb, err := strconv.ParseFloat(parts[4], 64)
	if err != nil {
		return nil
	}
	connects, err := strconv.Atoi(parts[5])
	if err != nil {
		return nil
	}
	return &CurlRecord{Label: parts[0], Code: code, Size: size, Total: total,
		TTFB: ttfb, Connects: connects}
}

// SampleMbps is the body-only throughput of one sample. A truncated body is
// still a valid measurement, exactly like curl's own speed_download.
func SampleMbps(rec CurlRecord) float64 {
	body := rec.Total - rec.TTFB
	if body <= 0 || rec.Size <= 0 {
		return 0
	}
	return float64(rec.Size) * 8 / 1e6 / body
}

// PlanNodeCaps builds the per-block --max-time list: [warm-up, samples...].
func PlanNodeCaps(budget float64, cfg Config) []int {
	var caps []int
	remaining := budget
	if remaining > float64(cfg.WarmCap+cfg.MeasureSecs) {
		caps = append(caps, cfg.WarmCap)
		remaining -= float64(cfg.WarmCap)
	}
	blocks := cfg.Samples
	if cfg.TotalAttempts < blocks {
		blocks = cfg.TotalAttempts
	}
	if blocks < 1 {
		blocks = 1
	}
	for len(caps) < blocks+1 && remaining >= 1.0 {
		share := int(remaining / float64(blocks+1-len(caps)))
		capN := share
		if capN > cfg.MeasureSecs {
			capN = cfg.MeasureSecs
		}
		if capN < 1 {
			capN = 1
		}
		caps = append(caps, capN)
		remaining -= float64(capN)
	}
	return caps
}

// BuildCurlArgs renders the single-process `--next` curl command.
func BuildCurlArgs(cfg Config, port int, caps []int) []string {
	cmd := append([]string{}, cfg.ExternalCommand...)
	cmd = append(cmd, "curl")
	proxy := fmt.Sprintf("http://127.0.0.1:%d", port)
	for i, capSec := range caps {
		if i > 0 {
			cmd = append(cmd, "--next")
		}
		label := fmt.Sprintf("%s%d", CurlLabel, i)
		cmd = append(cmd, "-s", "-o", "/dev/null", "-w",
			label+" "+CurlWriteOut+"\n",
			"--max-time", strconv.Itoa(capSec), "-A", UserAgent)
		if i > 0 {
			cmd = append(cmd, "-r", "0-7999999")
		}
		target := cfg.WarmURL
		if i > 0 {
			target = cfg.SpeedURL
		}
		cmd = append(cmd, "-x", proxy, target)
	}
	return cmd
}

// CurlMeasureNode runs one curl process and reduces its labelled blocks.
func CurlMeasureNode(ctx context.Context, rt *Runtime, cfg Config, port int, caps []int) Result {
	args := BuildCurlArgs(cfg, port, caps)
	budget := time.Duration(0)
	for _, c := range caps {
		budget += time.Duration(c) * time.Second
	}
	budget += 5 * time.Second
	bin := "curl"
	if len(args) > 0 {
		bin = args[0]
		args = args[1:]
	}
	stdout, timedOut, err := rt.runner().Run(ctx, bin, args, budget)
	if err != nil && len(stdout) == 0 && !timedOut {
		return Result{OK: false, Retries: 0}
	}
	recs := map[string]*CurlRecord{}
	for _, line := range strings.Split(string(stdout), "\n") {
		rec := ParseCurlLine(line)
		if rec != nil {
			recs[rec.Label] = rec
		}
	}
	var samples []float64
	failed := 0
	for i := 1; i < len(caps); i++ {
		rec := recs[fmt.Sprintf("%s%d", CurlLabel, i)]
		if rec == nil || rec.Code != 200 {
			failed++
			continue
		}
		mbps := SampleMbps(*rec)
		if mbps > 0 {
			samples = append(samples, mbps)
		} else {
			failed++
		}
	}
	if len(samples) == 0 {
		return Result{OK: false, Retries: failed, TimedOut: timedOut}
	}
	sort.Float64s(samples)
	median := samples[len(samples)/2]
	return Result{OK: true, Median: &median, Samples: samples, Retries: failed,
		TimedOut: timedOut}
}

// MeasureNode is the bounded per-node measurement.
func MeasureNode(ctx context.Context, rt *Runtime, cfg Config, port int) Result {
	start := time.Now()
	caps := PlanNodeCaps(cfg.NodeMaxSecs, cfg)
	if len(caps) == 0 {
		return Result{}
	}
	res := CurlMeasureNode(ctx, rt, cfg, port, caps)
	res.Wall = round1(time.Since(start).Seconds())
	return res
}

func round1(v float64) float64 {
	s := strconv.FormatFloat(v, 'f', 1, 64)
	out, _ := strconv.ParseFloat(s, 64)
	return out
}
