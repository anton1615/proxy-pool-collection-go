// Package vghub ports the VPNGate hub: it aggregates the official client data
// file, the official CSV, the giamping API and local inbox drops, probes the
// merged store for liveness, scores it, and publishes the compact node payloads
// used by shared-mihomo and the speed daemon.
package vghub

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// Default source URLs and endpoints (live values).
const (
	DefaultBase        = "/var/lib/vpngate-hub"
	DefaultVPNGateURL  = "https://www.vpngate.net/api/iphone/"
	DefaultOfficialURL = "http://client.api.vpngate2.jp/api/"
	DefaultGiampingURL = "https://giamping.com/repository/zrequestandroid.php"

	DefaultUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
		"(KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36 Edg/148.0.0.0"

	SchemaVersion = 1
	RunsInStats   = 10
	RunsInHistory = 50
	RunsInDB      = 200
)

// Config carries every knob the live script and the shipped unit accept.
// Zero values are replaced by Defaults().
type Config struct {
	Base        string
	PublishDir  string
	InboxDir    string
	NodesPath   string // legacy nodes.json store/export
	StatsPath   string
	HistoryPath string
	LockPath    string
	DBPath      string // hub.sqlite (the live script's DB_PATH is live, not dead)
	JournalMode string

	CSVURL      string
	OfficialURL string
	GiampingURL string
	UA          string

	ConnectTimeout time.Duration
	ReadTimeout    time.Duration

	ShrinkRatio   float64
	ShrinkMinBase int
	SaveChunk     int

	PublishMaxDefault   int
	PublishWarnAbove    int
	RoundIntervalS      int
	PublishWindowFactor int

	ProbeTimeoutDefault       float64
	ProbeTimeoutCheap         float64
	ProbeTimeoutMin           float64
	ProbeConcurrencyDefault   int
	ProbeConcurrencyMax       int
	ProbeConcurrencyGuardMax  int
	ProbeConfirmConcurrency   int
	ProbeConfirmDeadline      float64
	ProbeRoundDeadlineDefault float64
	ProbeTier1FreshS          int
	ProbeTailDefault          int
	ProbeDeadlineDefault      float64
	ProbeFailObs              int
	ProbeObsFullEvery         int
	ScaleGuardSeconds         float64
	ProbeFallbackPort         int
	GPDefaultPort             int

	CFEnvPath     string
	CFAPIBase     string
	CFAccountID   string
	CFNamespaceID string
	KVMaxBytes    int

	// HTTP is the client used by the sources. Tests inject a client pointed at
	// httptest servers; nil means the default client built from the timeouts.
	HTTP *http.Client
	// Logf receives the hub's log lines (already timestamped by the caller).
	Logf func(string)
	// Now returns the current time; tests override it.
	Now func() time.Time
	// Stdout receives --probe-test / --verify-token output.
	Stdout io.Writer
	Stderr io.Writer
}

// Defaults returns the live script's defaults with the base directory from
// HUB_BASE when set.
func Defaults() Config {
	base := os.Getenv("HUB_BASE")
	if base == "" {
		base = DefaultBase
	}
	c := Config{
		Base:        base,
		PublishDir:  envStr("HUB_PUBLISH_DIR", join(base, "publish")),
		InboxDir:    envStr("HUB_INBOX_DIR", join(base, "inbox")),
		NodesPath:   envStr("HUB_STATE", join(base, "nodes.json")),
		StatsPath:   envStr("HUB_STATS", join(base, "stats.json")),
		HistoryPath: envStr("HUB_HISTORY", join(base, "history.json")),
		LockPath:    envStr("HUB_LOCK", join(base, "lock")),
		DBPath:      envStr("HUB_DB", join(base, "hub.sqlite")),
		JournalMode: envStr("HUB_JOURNAL_MODE", "WAL"),

		CSVURL:      envStr("HUB_CSV_URL", DefaultVPNGateURL),
		OfficialURL: envStr("HUB_CLIENT_URL", DefaultOfficialURL),
		GiampingURL: envStr("HUB_GIAMPING_URL", DefaultGiampingURL),
		UA:          envStr("HUB_UA", DefaultUA),

		ConnectTimeout: 15 * time.Second,
		ReadTimeout:    60 * time.Second,

		ShrinkRatio:   envFloat("HUB_SHRINK_RATIO", 0.5, 0, 1),
		ShrinkMinBase: envInt("HUB_SHRINK_MIN_BASE", 50, 0, 1<<30),
		SaveChunk:     envInt("HUB_SAVE_CHUNK", 2000, 1, 1<<30),

		PublishMaxDefault:   4000,
		PublishWarnAbove:    3000,
		RoundIntervalS:      30 * 60,
		PublishWindowFactor: 3,

		ProbeTimeoutDefault:       5.0,
		ProbeTimeoutCheap:         2.5,
		ProbeTimeoutMin:           2.5,
		ProbeConcurrencyDefault:   60,
		ProbeConcurrencyMax:       500,
		ProbeConcurrencyGuardMax:  60,
		ProbeConfirmConcurrency:   8,
		ProbeConfirmDeadline:      600.0,
		ProbeRoundDeadlineDefault: 1200.0,
		ProbeTier1FreshS:          6 * 3600,
		ProbeTailDefault:          1500,
		ProbeDeadlineDefault:      600.0,
		ProbeFailObs:              5,
		ProbeObsFullEvery:         10,
		ScaleGuardSeconds:         300,
		ProbeFallbackPort:         443,
		GPDefaultPort:             443,

		CFEnvPath:     envStr("HUB_CF_ENV", "/etc/vpngate-hub/cf.env"),
		CFAPIBase:     "https://api.cloudflare.com/client/v4",
		CFAccountID:   "182d0d5cabc5154209edb118df18dbc2",
		CFNamespaceID: "fff1fffb46104349b6e5ab16baa9e05c",
		KVMaxBytes:    25 * 1024 * 1024,

		Now:    time.Now,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	}
	// Publish max keeps the live env override (PUBLISH_MAX is read per round in
	// Python; the default lives here so tests can shrink it).
	c.PublishMaxDefault = envInt("PUBLISH_MAX", c.PublishMaxDefault, 1, 1_000_000)
	if c.Logf == nil {
		c.Logf = func(line string) { fmt.Fprintln(os.Stdout, line) }
	}
	return c
}

// Normalize fills zero fields from Defaults without disturbing overrides.
func (c Config) Normalize() Config {
	d := Defaults()
	if c.Base == "" {
		c.Base = d.Base
	}
	if c.PublishDir == "" {
		c.PublishDir = join(c.Base, "publish")
	}
	if c.InboxDir == "" {
		c.InboxDir = join(c.Base, "inbox")
	}
	if c.NodesPath == "" {
		c.NodesPath = join(c.Base, "nodes.json")
	}
	if c.StatsPath == "" {
		c.StatsPath = join(c.Base, "stats.json")
	}
	if c.HistoryPath == "" {
		c.HistoryPath = join(c.Base, "history.json")
	}
	if c.LockPath == "" {
		c.LockPath = join(c.Base, "lock")
	}
	if c.DBPath == "" {
		c.DBPath = join(c.Base, "hub.sqlite")
	}
	if c.JournalMode == "" {
		c.JournalMode = d.JournalMode
	}
	if c.CSVURL == "" {
		c.CSVURL = d.CSVURL
	}
	if c.OfficialURL == "" {
		c.OfficialURL = d.OfficialURL
	}
	if c.GiampingURL == "" {
		c.GiampingURL = d.GiampingURL
	}
	if c.UA == "" {
		c.UA = d.UA
	}
	if c.ConnectTimeout <= 0 {
		c.ConnectTimeout = d.ConnectTimeout
	}
	if c.ReadTimeout <= 0 {
		c.ReadTimeout = d.ReadTimeout
	}
	if c.ShrinkRatio == 0 {
		c.ShrinkRatio = d.ShrinkRatio
	}
	if c.ShrinkMinBase == 0 {
		c.ShrinkMinBase = d.ShrinkMinBase
	}
	if c.SaveChunk == 0 {
		c.SaveChunk = d.SaveChunk
	}
	if c.PublishMaxDefault == 0 {
		c.PublishMaxDefault = d.PublishMaxDefault
	}
	if c.PublishWarnAbove == 0 {
		c.PublishWarnAbove = d.PublishWarnAbove
	}
	if c.RoundIntervalS == 0 {
		c.RoundIntervalS = d.RoundIntervalS
	}
	if c.PublishWindowFactor == 0 {
		c.PublishWindowFactor = d.PublishWindowFactor
	}
	if c.ProbeTimeoutDefault == 0 {
		c.ProbeTimeoutDefault = d.ProbeTimeoutDefault
	}
	if c.ProbeTimeoutCheap == 0 {
		c.ProbeTimeoutCheap = d.ProbeTimeoutCheap
	}
	if c.ProbeTimeoutMin == 0 {
		c.ProbeTimeoutMin = d.ProbeTimeoutMin
	}
	if c.ProbeConcurrencyDefault == 0 {
		c.ProbeConcurrencyDefault = d.ProbeConcurrencyDefault
	}
	if c.ProbeConcurrencyMax == 0 {
		c.ProbeConcurrencyMax = d.ProbeConcurrencyMax
	}
	if c.ProbeConcurrencyGuardMax == 0 {
		c.ProbeConcurrencyGuardMax = d.ProbeConcurrencyGuardMax
	}
	if c.ProbeConfirmConcurrency == 0 {
		c.ProbeConfirmConcurrency = d.ProbeConfirmConcurrency
	}
	if c.ProbeConfirmDeadline == 0 {
		c.ProbeConfirmDeadline = d.ProbeConfirmDeadline
	}
	if c.ProbeRoundDeadlineDefault == 0 {
		c.ProbeRoundDeadlineDefault = d.ProbeRoundDeadlineDefault
	}
	if c.ProbeTier1FreshS == 0 {
		c.ProbeTier1FreshS = d.ProbeTier1FreshS
	}
	if c.ProbeTailDefault == 0 {
		c.ProbeTailDefault = d.ProbeTailDefault
	}
	if c.ProbeDeadlineDefault == 0 {
		c.ProbeDeadlineDefault = d.ProbeDeadlineDefault
	}
	if c.ProbeFailObs == 0 {
		c.ProbeFailObs = d.ProbeFailObs
	}
	if c.ProbeObsFullEvery == 0 {
		c.ProbeObsFullEvery = d.ProbeObsFullEvery
	}
	if c.ScaleGuardSeconds == 0 {
		c.ScaleGuardSeconds = d.ScaleGuardSeconds
	}
	if c.ProbeFallbackPort == 0 {
		c.ProbeFallbackPort = d.ProbeFallbackPort
	}
	if c.GPDefaultPort == 0 {
		c.GPDefaultPort = d.GPDefaultPort
	}
	if c.CFEnvPath == "" {
		c.CFEnvPath = d.CFEnvPath
	}
	if c.CFAPIBase == "" {
		c.CFAPIBase = d.CFAPIBase
	}
	if c.CFAccountID == "" {
		c.CFAccountID = d.CFAccountID
	}
	if c.CFNamespaceID == "" {
		c.CFNamespaceID = d.CFNamespaceID
	}
	if c.KVMaxBytes == 0 {
		c.KVMaxBytes = d.KVMaxBytes
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Logf == nil {
		c.Logf = d.Logf
	}
	if c.Stdout == nil {
		c.Stdout = os.Stdout
	}
	if c.Stderr == nil {
		c.Stderr = os.Stderr
	}
	return c
}

// HTTPClient returns c.HTTP or a client with the live connect/read budget.
func (c Config) HTTPClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	tr := &http.Transport{
		DialContext: (&net.Dialer{Timeout: c.ConnectTimeout}).DialContext,
	}
	return &http.Client{Transport: tr, Timeout: c.ReadTimeout}
}

func (c Config) log(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	c.Logf(c.Now().UTC().Format("2006-01-02T15:04:05Z") + " " + msg)
}

func (c Config) nowISO() string {
	return c.Now().UTC().Format("2006-01-02T15:04:05Z")
}

func join(a, b string) string { return strings.TrimRight(a, "/") + "/" + b }

func envStr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func envInt(name string, def, lo, hi int) int {
	raw := os.Getenv(name)
	if strings.TrimSpace(raw) == "" {
		return def
	}
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return def
	}
	if v < lo {
		v = lo
	}
	if v > hi {
		v = hi
	}
	return v
}

func envFloat(name string, def, lo, hi float64) float64 {
	raw := os.Getenv(name)
	if strings.TrimSpace(raw) == "" {
		return def
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil {
		return def
	}
	if v < lo {
		v = lo
	}
	if v > hi {
		v = hi
	}
	return v
}

// insecureClient mirrors the live SSL-error retry path.
func insecureClient(c Config) *http.Client {
	tr := &http.Transport{
		DialContext:     (&net.Dialer{Timeout: c.ConnectTimeout}).DialContext,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // live retry behavior
	}
	return &http.Client{Transport: tr, Timeout: c.ReadTimeout}
}
