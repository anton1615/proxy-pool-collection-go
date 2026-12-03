// Package vgspeed is the Go port of the VPNGate speed/quality daemon
// (shared-mihomo/speed/vpngate-speed.py). It measures alive nodes through one
// generated mihomo config, writes the speed EWMA and quality profile columns
// the hub publishes, and never writes scamalytics data into the published `q`.
package vgspeed

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// SpeedSemantics marks the measurement formula stored in meta.sp_semantics.
// The sample is the body transfer time only (time_total - time_starttransfer).
const SpeedSemantics = "body-only/2026-10-21"

// UserAgent used by the measurement and every provider call.
const UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
	"(KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36 Edg/148.0.0.0"

// Config carries every SPEED_* environment value the live daemon reads. The
// shipped unit only supplies an EnvironmentFile, so there are no flags.
type Config struct {
	Base     string
	DBPath   string
	WorkDir  string
	X4Path   string
	Publish  string // publish/hub-nodes.json
	Alive    string // publish/alive-nodes.json
	GPCfg    string // publish/hub-gpcfg.json
	GPPort   int
	Mihomo   string
	PeerURL  string
	SpeedURL string
	WarmURL  string

	ProxycheckEnv   string
	ScamalyticsEnv  string
	Batch           int
	MinAgeS         float64
	LoadLimit       float64
	IdleSleep       int
	LoadSleep       int
	MeasureSecs     int
	WarmCap         int
	NodeMaxSecs     float64
	TotalAttempts   int
	FailCooldownN   int
	FailCooldownS   float64
	DeadCooldownS   float64
	Parallel        int
	UAlpha          float64
	Samples         int
	BasePort        int
	OneShot         bool
	ResetSP         bool
	SkipQuality     bool
	QBackfill       int
	OnlyHosts       []string
	PCDailyMax      int
	SADailyMax      int
	SATopN          int
	IPABatch        int
	IPABatchMinGap  float64
	BackfillOnly    bool
	MihomoStartup   time.Duration
	ExternalCommand []string // stdbuf prefix, resolved at startup
}

// Defaults are the live daemon's env fallbacks (R1: live wins over plan text);
// SPEED_BASE_PORT overrides the 21000+i scratch ports.
func Defaults() Config {
	base := "/var/lib/vpngate-hub"
	return Config{
		Base:           base,
		DBPath:         filepath.Join(base, "hub.sqlite"),
		WorkDir:        filepath.Join(base, "speedwork"),
		X4Path:         filepath.Join(base, "x4ranges.json"),
		Publish:        filepath.Join(base, "publish/hub-nodes.json"),
		Alive:          filepath.Join(base, "publish/alive-nodes.json"),
		GPCfg:          filepath.Join(base, "publish/hub-gpcfg.json"),
		GPPort:         443,
		Mihomo:         "/opt/vpngate-speed/mihomo",
		PeerURL:        "https://vpngate.whoamibb.eu.cc/api/peer",
		SpeedURL:       "https://speed.cloudflare.com/__down?bytes=8000000",
		WarmURL:        "https://speed.cloudflare.com/__down?bytes=200000",
		ProxycheckEnv:  "/etc/vpngate-hub/proxycheck.env",
		ScamalyticsEnv: "/etc/vpngate-hub/scamalytics.env",
		Batch:          48,
		MinAgeS:        3600,
		LoadLimit:      3.0,
		IdleSleep:      120,
		LoadSleep:      300,
		MeasureSecs:    6,
		WarmCap:        3,
		NodeMaxSecs:    20,
		TotalAttempts:  3,
		FailCooldownN:  5,
		FailCooldownS:  24 * 3600,
		DeadCooldownS:  2 * 3600,
		Parallel:       16,
		UAlpha:         0.3,
		Samples:        3,
		BasePort:       21000,
		QBackfill:      250,
		PCDailyMax:     950,
		SADailyMax:     160,
		SATopN:         1200,
		IPABatch:       100,
		IPABatchMinGap: 5.0,
		MihomoStartup:  7 * time.Second,
	}
}

// LoadEnv applies the SPEED_* environment over getenv. A specific path
// variable wins over the value derived from SPEED_BASE.
func LoadEnv(cfg Config, getenv func(string) string) Config {
	if getenv == nil {
		getenv = os.Getenv
	}
	if v := getenv("SPEED_BASE"); v != "" {
		cfg.Base = v
		// Recomputed only where the specific variable is absent, matching the
		// Python module-level defaults evaluated after BASE.
		cfg.DBPath = filepath.Join(v, "hub.sqlite")
		cfg.WorkDir = filepath.Join(v, "speedwork")
		cfg.X4Path = filepath.Join(v, "x4ranges.json")
		cfg.Publish = filepath.Join(v, "publish/hub-nodes.json")
		cfg.Alive = filepath.Join(v, "publish/alive-nodes.json")
		cfg.GPCfg = filepath.Join(v, "publish/hub-gpcfg.json")
	}
	str := func(key string, dst *string) {
		if v := getenv(key); v != "" {
			*dst = v
		}
	}
	str("SPEED_DB", &cfg.DBPath)
	str("SPEED_WORK", &cfg.WorkDir)
	str("SPEED_X4", &cfg.X4Path)
	str("SPEED_PUBLISH", &cfg.Publish)
	str("SPEED_ALIVE", &cfg.Alive)
	str("SPEED_GP_CFG", &cfg.GPCfg)
	str("SPEED_MIHOMO", &cfg.Mihomo)
	str("SPEED_PEER_URL", &cfg.PeerURL)
	str("SPEED_URL", &cfg.SpeedURL)
	str("SPEED_WARM_URL", &cfg.WarmURL)
	str("SPEED_PC_ENV", &cfg.ProxycheckEnv)
	str("SPEED_SA_ENV", &cfg.ScamalyticsEnv)

	cfg.GPPort = envInt(getenv, "SPEED_GP_PORT", cfg.GPPort)
	cfg.Batch = envInt(getenv, "SPEED_BATCH", cfg.Batch)
	cfg.MinAgeS = envFloat(getenv, "SPEED_MIN_AGE", cfg.MinAgeS)
	cfg.LoadLimit = envFloat(getenv, "SPEED_LOAD_LIMIT", cfg.LoadLimit)
	cfg.IdleSleep = envInt(getenv, "SPEED_IDLE_SLEEP", cfg.IdleSleep)
	cfg.LoadSleep = envInt(getenv, "SPEED_LOAD_SLEEP", cfg.LoadSleep)
	cfg.MeasureSecs = envInt(getenv, "SPEED_MEASURE_SECS", cfg.MeasureSecs)
	cfg.WarmCap = envInt(getenv, "SPEED_WARM_SECS", cfg.WarmCap)
	cfg.NodeMaxSecs = envFloat(getenv, "SPEED_NODE_MAX_SECS", cfg.NodeMaxSecs)
	cfg.TotalAttempts = envInt(getenv, "SPEED_TOTAL_ATTEMPTS", cfg.TotalAttempts)
	cfg.FailCooldownN = envInt(getenv, "SPEED_FAIL_COOLDOWN_N", cfg.FailCooldownN)
	cfg.FailCooldownS = envFloat(getenv, "SPEED_FAIL_COOLDOWN_S", cfg.FailCooldownS)
	cfg.DeadCooldownS = envFloat(getenv, "SPEED_DEAD_COOLDOWN_S", cfg.DeadCooldownS)
	cfg.Parallel = envInt(getenv, "SPEED_PARALLEL", cfg.Parallel)
	cfg.UAlpha = envFloat(getenv, "SPEED_U_ALPHA", cfg.UAlpha)
	cfg.Samples = envInt(getenv, "SPEED_SAMPLES", cfg.Samples)
	cfg.BasePort = envInt(getenv, "SPEED_BASE_PORT", cfg.BasePort)
	cfg.QBackfill = envInt(getenv, "SPEED_Q_BACKFILL", cfg.QBackfill)
	cfg.PCDailyMax = envInt(getenv, "SPEED_PC_MAX", cfg.PCDailyMax)
	cfg.SADailyMax = envInt(getenv, "SPEED_SA_MAX", cfg.SADailyMax)
	cfg.SATopN = envInt(getenv, "SPEED_SA_TOP", cfg.SATopN)
	cfg.IPABatch = envInt(getenv, "SPEED_IPA_BATCH", cfg.IPABatch)
	cfg.IPABatchMinGap = envFloat(getenv, "SPEED_IPA_BATCH_INTERVAL", cfg.IPABatchMinGap)
	cfg.OnlyHosts = nil
	if v := getenv("SPEED_ONLY_HOSTS"); v != "" {
		for _, h := range strings.Split(v, ",") {
			if h = strings.TrimSpace(h); h != "" {
				cfg.OnlyHosts = append(cfg.OnlyHosts, h)
			}
		}
	}
	cfg.OneShot = getenv("SPEED_ONESHOT") == "1"
	cfg.ResetSP = getenv("SPEED_RESET_SP") == "1"
	cfg.SkipQuality = getenv("SPEED_NO_QUALITY") == "1"
	cfg.BackfillOnly = getenv("SPEED_BACKFILL_ONLY") == "1"
	return cfg
}

func envInt(getenv func(string) string, key string, def int) int {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func envFloat(getenv func(string) string, key string, def float64) float64 {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return def
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return def
	}
	return f
}

// LoadEnvFile parses a systemd-style EnvironmentFile. It returns nil when the
// file cannot be read.
func LoadEnvFile(path string) map[string]string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(key)] = strings.Trim(strings.TrimSpace(val), `"'`)
	}
	return out
}
