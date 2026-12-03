// Package urnhub ports urn-hub.py: enumerate every online URnetwork provider
// and publish the open set for the proxy pool.
package urnhub

import (
	"fmt"
	"net/http"
	"path/filepath"
	"time"
)

// Defaults copied from urn-hub.py.
const (
	DefaultAPIBase     = "https://api.bringyour.com"
	DefaultPage        = 100
	DefaultBackoffsMax = 10
	DefaultRiskMax     = 70
	DefaultDeadFails   = 3
	DefaultShrinkRatio = 0.5
	FreshWindow        = 90 * time.Second
)

// Config is the resolved runtime knobs. Every path can be overridden; the
// zero-value fields are filled by normalize.
type Config struct {
	Dir           string
	DBPath        string
	PoolPath      string
	SpeedPoolPath string
	OpenPath      string
	APIBase       string
	Page          int
	PageSleep     time.Duration
	BackoffsMax   int
	RiskMax       int
	DeadFails     int
	ShrinkRatio   float64
	HTTP          *http.Client
	Now           func() time.Time
	Sleep         func(time.Duration)
	Log           func(string)
}

// Default builds the live defaults rooted at dir (the directory that holds
// hub.sqlite, pool.txt, speed-pool.txt and hub-open.json).
func Default(dir string) *Config {
	return &Config{
		Dir:           dir,
		DBPath:        filepath.Join(dir, "hub.sqlite"),
		PoolPath:      filepath.Join(dir, "pool.txt"),
		SpeedPoolPath: filepath.Join(dir, "speed-pool.txt"),
		OpenPath:      filepath.Join(dir, "hub-open.json"),
		APIBase:       DefaultAPIBase,
		Page:          DefaultPage,
		PageSleep:     200 * time.Millisecond,
		BackoffsMax:   DefaultBackoffsMax,
		RiskMax:       DefaultRiskMax,
		DeadFails:     DefaultDeadFails,
		ShrinkRatio:   DefaultShrinkRatio,
	}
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
		if c.OpenPath == "" {
			c.OpenPath = filepath.Join(c.Dir, "hub-open.json")
		}
	}
	if c.APIBase == "" {
		c.APIBase = DefaultAPIBase
	}
	if c.Page <= 0 {
		c.Page = DefaultPage
	}
	if c.PageSleep <= 0 {
		c.PageSleep = 200 * time.Millisecond
	}
	if c.BackoffsMax <= 0 {
		c.BackoffsMax = DefaultBackoffsMax
	}
	if c.RiskMax == 0 {
		c.RiskMax = DefaultRiskMax
	}
	if c.DeadFails <= 0 {
		c.DeadFails = DefaultDeadFails
	}
	if c.ShrinkRatio == 0 {
		c.ShrinkRatio = DefaultShrinkRatio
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
	if c.Log == nil {
		c.Log = func(msg string) {
			fmt.Printf("[%s] %s\n", time.Now().Format("2006-01-02 15:04:05"), msg)
		}
	}
}
