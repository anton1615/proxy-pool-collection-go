// Package urnspeed ports urn-speed.py: a resident daemon that dials URnetwork
// providers through a pinned urnproxy, measures liveness/throughput/exit risk,
// and writes the results into hub.sqlite for urn-hub publishing.
package urnspeed

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Defaults copied from urn-speed.py.
const (
	Batch               = 6
	DefaultWorkers      = 3
	DefaultPortBase     = 21500
	MinQuota            = int64(8) << 30
	DefaultDailyGB      = 300.0
	DefaultLoad         = 4.0
	DefaultSlack        = 180 * time.Second
	DefaultFailMax      = 5
	DefaultFailCooldown = 24 * time.Hour
	DefaultReadyTimeout = 45 * time.Second
	DefaultExitTTL      = 24 * time.Hour
	DefaultLiveBytes    = int64(200_000)
)

// SpawnSpec describes one urnproxy child.
type SpawnSpec struct {
	Exe        string
	Addr       string
	ProviderID string
	Env        []string
	LogPath    string
}

// Child is the subset of a spawned urnproxy the prober needs.
type Child interface {
	Exited() bool
	Kill() error
}

// Spawner starts one urnproxy. The default uses the OS; tests substitute it.
type Spawner func(spec SpawnSpec) (Child, error)

// ExitInfo is the ip-api answer used for the exit-risk score.
type ExitInfo struct {
	IP          string
	CountryCode string
	ISP         string
	Org         string
	Mobile      bool
	Proxy       bool
	Hosting     bool
}

// Config carries every knob and every injectable seam. Zero values are filled
// by normalize.
type Config struct {
	Dir           string
	DBPath        string
	PoolPath      string
	SpeedPoolPath string
	PoolDBPath    string
	LogDir        string

	Urnproxy    string
	EgressProxy string
	APIBase     string

	Batch        int
	Workers      int
	PortBase     int
	MinQuota     int64
	DailyGB      float64
	LoadLimit    float64
	RoundSlack   time.Duration
	FailMax      int
	FailCooldown time.Duration
	ReadyTimeout time.Duration
	ExitTTL      time.Duration
	LiveBytes    int64

	SpeedFraction float64

	HTTP   *http.Client
	Now    func() time.Time
	Sleep  func(time.Duration)
	Random func() float64

	LoadAvg func() (float64, error)
	Spawn   Spawner
	Alive   func(port int, timeout time.Duration) (bool, float64)
	Measure func(port int) (float64, int64, bool)
	Exit    func(port int) (ExitInfo, bool)
	Log     func(string)
}

// Default builds the live defaults rooted at dir.
func Default(dir string) *Config {
	home, _ := os.UserHomeDir()
	c := &Config{
		Dir:           dir,
		DBPath:        filepath.Join(dir, "hub.sqlite"),
		PoolPath:      filepath.Join(dir, "pool.txt"),
		SpeedPoolPath: filepath.Join(dir, "speed-pool.txt"),
		PoolDBPath:    filepath.Join(dir, "db.sqlite"),
		LogDir:        "/tmp/urnspd",
		Urnproxy:      envOr("URNPROXY", filepath.Join(home, "urnproxy")),
		EgressProxy:   os.Getenv("URN_SPEED_PROXY"),
		APIBase:       "https://api.bringyour.com",
		Batch:         Batch,
		Workers:       intEnv("SPEED_WORKERS", DefaultWorkers),
		PortBase:      intEnv("URN_SPEED_PORT_BASE", DefaultPortBase),
		MinQuota:      MinQuota,
		DailyGB:       floatEnv("SPEED_DAILY_GB", DefaultDailyGB),
		LoadLimit:     floatEnv("SPEED_LOAD_LIMIT", DefaultLoad),
		RoundSlack:    DefaultSlack,
		FailMax:       DefaultFailMax,
		FailCooldown:  DefaultFailCooldown,
		ReadyTimeout:  DefaultReadyTimeout,
		ExitTTL:       DefaultExitTTL,
		LiveBytes:     DefaultLiveBytes,
		SpeedFraction: floatEnv("SPEED_MEASURE_FRACTION", 0),
	}
	return c
}

func (c *Config) normalize() {
	if c.Dir != "" {
		if c.DBPath == "" {
			c.DBPath = filepath.Join(c.Dir, "hub.sqlite")
		}
		if c.PoolPath == "" {
			c.PoolPath = filepath.Join(c.Dir, "pool.txt")
		}
		if c.SpeedPoolPath == "" {
			c.SpeedPoolPath = filepath.Join(c.Dir, "speed-pool.txt")
		}
		if c.PoolDBPath == "" {
			c.PoolDBPath = filepath.Join(c.Dir, "db.sqlite")
		}
	}
	if c.LogDir == "" {
		c.LogDir = "/tmp/urnspd"
	}
	if c.APIBase == "" {
		c.APIBase = "https://api.bringyour.com"
	}
	if c.Batch <= 0 {
		c.Batch = Batch
	}
	if c.Workers <= 0 {
		c.Workers = DefaultWorkers
	}
	if c.PortBase <= 0 {
		c.PortBase = DefaultPortBase
	}
	if c.MinQuota == 0 {
		c.MinQuota = MinQuota
	}
	// DailyGB and LoadLimit keep an explicit 0: Python treats a zero budget as
	// unlimited and a zero load limit as always-idle. Default supplies 300/4.
	if c.RoundSlack <= 0 {
		c.RoundSlack = DefaultSlack
	}
	if c.FailMax <= 0 {
		c.FailMax = DefaultFailMax
	}
	if c.FailCooldown <= 0 {
		c.FailCooldown = DefaultFailCooldown
	}
	if c.ReadyTimeout <= 0 {
		c.ReadyTimeout = DefaultReadyTimeout
	}
	if c.ExitTTL <= 0 {
		c.ExitTTL = DefaultExitTTL
	}
	if c.LiveBytes <= 0 {
		c.LiveBytes = DefaultLiveBytes
	}
	if c.HTTP == nil {
		c.HTTP = &http.Client{}
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Sleep == nil {
		c.Sleep = time.Sleep
	}
	if c.Random == nil {
		c.Random = rand.Float64
	}
	if c.LoadAvg == nil {
		c.LoadAvg = readLoadAvg
	}
	if c.Spawn == nil {
		c.Spawn = spawnUrnproxy
	}
	if c.Alive == nil {
		c.Alive = SocksAlive
	}
	if c.Measure == nil {
		c.Measure = MeasureCurl
	}
	if c.Exit == nil {
		c.Exit = ExitQualitySocks
	}
	if c.Log == nil {
		c.Log = func(msg string) {
			fmt.Printf("[%s] %s\n", time.Now().Format("2006-01-02 15:04:05"), msg)
		}
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func intEnv(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n
		}
	}
	return def
}

func floatEnv(key string, def float64) float64 {
	if v := os.Getenv(key); v != "" {
		if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
			return f
		}
	}
	return def
}
