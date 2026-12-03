// Package urn ports the live urnpool.py account-pool wrapper: one stable
// public port per client, one urnproxy child per client, quota bookkeeping
// against api.bringyour.com, and the wrapper HTTP API.
//
// Live behavior is the reference. Two profiles exist: "main" (the 8090
// deployment) and "roar" (the separate urn-roar deployment, an older variant
// with different provider tiers, no dashboard UI, no cooldown ledger, and a
// plain byte relay without the SOCKS5/HTTP-CONNECT bridge).
package urn

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Profile selects the wrapper variant to run.
type Profile string

const (
	// ProfileMain is the standard urn-pool deployment.
	ProfileMain Profile = "main"
	// ProfileRoar is the separate urn-roar deployment.
	ProfileRoar Profile = "roar"
)

// Defaults copied from urnpool.py.
const (
	DefaultAPIURL             = "https://api.bringyour.com"
	DefaultCountry            = "United States"
	DefaultPublicPortBase     = 21000
	DefaultInternalPortBase   = 31000
	AccountsPerInstance       = 1
	RotateQuotaFraction       = 0.05
	DefaultDrainTimeout       = 120.0
	defaultKillRespGrace      = 1.0
	defaultKillReqGrace       = 30.0
	DefaultProbeConcurrency   = 4
	DefaultProbeSample        = 24
	DefaultBackendReadySecs   = 15.0
	DefaultBurstReadySecs     = 45.0
	defaultWakeBackoffSecs    = 15.0
	defaultPollIntervalSecs   = 300.0
	defaultIdleTTLSecs        = 1200.0
	defaultBindWaitSecs       = 90.0
	defaultAPIPort            = 8090
	pickMemory                = 100
	deadFails                 = 3
	hubFreshSeconds           = 3900.0
	providerCacheSeconds      = 600.0
	warmerTTLSeconds          = 900.0
	warmerStaleSeconds        = 14400.0
	scoreTTLSeconds           = 24 * 3600.0
	drainPollSeconds          = 1.0
	backendDialRetryWindow    = 20.0
	backendDialAttemptTimeout = 3.0
	backendDialRetrySleep     = 0.3
	handshakeSeconds          = 60.0
	socks5InnerTimeoutSeconds = 25.0
)

// Options carries every live flag and environment variable plus the shadow
// port-base overrides from the Go rewrite plan.
type Options struct {
	Dir          string
	Pool         string
	AuthDir      string
	DB           string
	LogDir       string
	UrnProxy     string
	HubOpen      string
	HubDB        string
	BindHost     string
	BindWait     float64 // seconds
	APIBindHost  string
	APIPort      int
	PollInterval float64 // seconds
	IdleTTL      float64 // seconds
	UIToken      string
	Profile      Profile

	PublicPortBase   int
	InternalPortBase int

	APIURL        string
	KillReqGrace  float64 // seconds
	KillRespGrace float64

	// Injection points for tests; zero values mean the live defaults.
	HTTPClient *http.Client
	Rand       *rand.Rand
	Now        func() time.Time
	Logf       func(format string, args ...any)
	Sleep      func(d time.Duration)
	// ExtraEnv is appended to every urnproxy child environment. Production
	// leaves it empty; tests use it to steer the fake adapter.
	ExtraEnv []string
}

// DefaultOptions mirrors urnpool.py's module defaults: state paths sit next
// to the working directory, URNPROXY may override the adapter path, and the
// kill graces come from the environment.
func DefaultOptions() Options {
	proxy := os.Getenv("URNPROXY")
	if proxy == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			home = "."
		}
		proxy = filepath.Join(home, "urnproxy")
	}
	return Options{
		Dir:              ".",
		Pool:             "pool.txt",
		AuthDir:          "auth",
		DB:               "db.sqlite",
		LogDir:           "logs",
		UrnProxy:         proxy,
		BindWait:         defaultBindWaitSecs,
		APIPort:          defaultAPIPort,
		PollInterval:     defaultPollIntervalSecs,
		IdleTTL:          defaultIdleTTLSecs,
		Profile:          ProfileMain,
		PublicPortBase:   DefaultPublicPortBase,
		InternalPortBase: DefaultInternalPortBase,
		APIURL:           DefaultAPIURL,
		KillReqGrace:     envFloat("KILL_REQ_GRACE", defaultKillReqGrace),
		KillRespGrace:    envFloat("KILL_RESP_GRACE", defaultKillRespGrace),
	}
}

func envFloat(name string, def float64) float64 {
	raw := os.Getenv(name)
	if raw == "" {
		return def
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil {
		return def
	}
	return v
}

// ParseArgs parses the live command line. Names and units match urnpool.py;
// the port-base, profile, hub-file and api-url flags are Go additions.
func ParseArgs(argv []string) (Options, error) {
	o := DefaultOptions()
	fs := flag.NewFlagSet("urn", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	profile := string(o.Profile)
	fs.StringVar(&o.Dir, "dir", o.Dir, "base directory for relative state paths")
	fs.StringVar(&o.Pool, "pool", o.Pool, "account seedphrases, one per line")
	fs.StringVar(&o.AuthDir, "auth-dir", o.AuthDir, "account metadata directory")
	fs.StringVar(&o.DB, "db", o.DB, "state database")
	fs.StringVar(&o.LogDir, "log-dir", o.LogDir, "urnproxy log directory")
	fs.StringVar(&o.UrnProxy, "urnproxy", o.UrnProxy, "urnproxy adapter binary")
	fs.StringVar(&o.HubOpen, "hub-open", o.HubOpen, "urn-hub open-set JSON (default: next to --db)")
	fs.StringVar(&o.HubDB, "hub-db", o.HubDB, "urn-hub provider database (default: next to --db)")
	fs.StringVar(&o.BindHost, "bind-host", o.BindHost, "address the API and relays listen on (default: Tailscale address)")
	fs.Float64Var(&o.BindWait, "bind-wait", o.BindWait, "seconds to wait for the Tailscale address")
	fs.StringVar(&o.APIBindHost, "api-bind-host", o.APIBindHost, "address the API listens on (default: --bind-host)")
	fs.IntVar(&o.APIPort, "api-port", o.APIPort, "API port")
	fs.Float64Var(&o.PollInterval, "poll-interval", o.PollInterval, "seconds between balance polls")
	fs.Float64Var(&o.IdleTTL, "idle-ttl", o.IdleTTL, "seconds without traffic before an adapter is parked, 0 disables")
	fs.StringVar(&o.UIToken, "ui-token", o.UIToken, "alias every API path under /<token>/")
	fs.IntVar(&o.PublicPortBase, "public-port-base", o.PublicPortBase, "first public front port")
	fs.IntVar(&o.InternalPortBase, "internal-port-base", o.InternalPortBase, "first internal urnproxy port")
	fs.StringVar(&profile, "profile", profile, "variant to run: main or roar")
	fs.StringVar(&o.APIURL, "api-url", o.APIURL, "URnetwork API base URL")
	if err := fs.Parse(argv); err != nil {
		return Options{}, err
	}
	if fs.NArg() > 0 {
		return Options{}, fmt.Errorf("unrecognized arguments: %s", strings.Join(fs.Args(), " "))
	}
	o.Profile = Profile(profile)
	if err := o.Validate(); err != nil {
		return Options{}, err
	}
	return o, nil
}

var uiTokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// reservedPaths is per profile: roar has no cooldown or ui-state route, so
// those names are usable as a token there, exactly like the live file.
var (
	mainReserved = map[string]bool{
		"register": true, "delete": true, "sub": true, "locations": true,
		"status": true, "country": true, "rotate": true, "providers": true,
		"cooldown": true, "favicon.ico": true, "ui-state": true,
	}
	roarReserved = map[string]bool{
		"register": true, "delete": true, "sub": true, "locations": true,
		"status": true, "country": true, "rotate": true, "providers": true,
		"favicon.ico": true,
	}
)

// NormalizeProfile maps an empty profile to main and rejects unknown names.
func NormalizeProfile(p Profile) (Profile, error) {
	switch Profile(strings.ToLower(string(p))) {
	case "", ProfileMain:
		return ProfileMain, nil
	case ProfileRoar:
		return ProfileRoar, nil
	default:
		return "", fmt.Errorf("unknown profile %q (want main or roar)", string(p))
	}
}

// Validate checks the values argparse would reject at startup.
func (o *Options) Validate() error {
	prof, err := NormalizeProfile(o.Profile)
	if err != nil {
		return err
	}
	o.Profile = prof
	if o.UIToken != "" {
		reserved := mainReserved
		if o.Profile == ProfileRoar {
			reserved = roarReserved
		}
		if !uiTokenPattern.MatchString(o.UIToken) || reserved[o.UIToken] {
			return errors.New("--ui-token must be 1-64 chars of [A-Za-z0-9_-] and not an API path name")
		}
	}
	if o.APIPort < 0 || o.APIPort > 65535 {
		return fmt.Errorf("--api-port %d out of range", o.APIPort)
	}
	if o.PublicPortBase <= 0 || o.PublicPortBase > 65535 {
		return fmt.Errorf("--public-port-base %d out of range", o.PublicPortBase)
	}
	if o.InternalPortBase <= 0 || o.InternalPortBase > 65535 {
		return fmt.Errorf("--internal-port-base %d out of range", o.InternalPortBase)
	}
	if o.BindWait < 0 || o.PollInterval < 0 || o.IdleTTL < 0 || o.KillReqGrace < 0 || o.KillRespGrace < 0 {
		return errors.New("durations and graces must not be negative")
	}
	o.APIURL = strings.TrimRight(o.APIURL, "/")
	return nil
}

// Resolve makes every state path absolute. Relative paths resolve against
// Dir, whose default is the working directory (the shipped unit sets it).
func (o *Options) Resolve() error {
	dir := o.Dir
	if dir == "" {
		dir = "."
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	o.Dir = absDir
	o.Pool = joinDir(absDir, o.Pool)
	o.AuthDir = joinDir(absDir, o.AuthDir)
	o.DB = joinDir(absDir, o.DB)
	o.LogDir = joinDir(absDir, o.LogDir)
	o.HubOpen = joinDir(absDir, o.HubOpen)
	o.HubDB = joinDir(absDir, o.HubDB)
	if o.HubOpen == "" {
		o.HubOpen = filepath.Join(filepath.Dir(o.DB), "hub-open.json")
	}
	if o.HubDB == "" {
		o.HubDB = filepath.Join(filepath.Dir(o.DB), "hub.sqlite")
	}
	if o.UrnProxy == "" {
		o.UrnProxy = "urnproxy"
	}
	o.UrnProxy = expandTilde(o.UrnProxy)
	o.APIURL = strings.TrimRight(o.APIURL, "/")
	if o.APIURL == "" {
		o.APIURL = DefaultAPIURL
	}
	return nil
}

func joinDir(dir, path string) string {
	if path == "" {
		return ""
	}
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(dir, path)
}

func expandTilde(path string) string {
	if path == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
	}
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

// DetectBindHost finds this host's Tailscale address. It returns "" when no
// method works; the caller decides whether to wait or fail.
func DetectBindHost() string {
	for _, binary := range []string{"tailscale", "/usr/bin/tailscale", "/usr/local/bin/tailscale"} {
		out, err := runOutput(10*time.Second, binary, "ip", "-4")
		if err != nil {
			continue
		}
		out = strings.TrimSpace(out)
		if out != "" {
			return strings.TrimSpace(strings.Split(out, "\n")[0])
		}
	}
	out, err := runOutput(10*time.Second, "ip", "-4", "-o", "addr", "show")
	if err == nil {
		for _, line := range strings.Split(out, "\n") {
			if !strings.Contains(line, "tailscale") {
				continue
			}
			parts := strings.Fields(line)
			if len(parts) >= 4 && parts[2] == "inet" {
				return strings.Split(parts[3], "/")[0]
			}
		}
	}
	// Tailscale hands out addresses in 100.64.0.0/10.
	host, err := os.Hostname()
	if err == nil {
		addrs, err := net.LookupHost(host)
		if err == nil {
			for _, addr := range addrs {
				ip := net.ParseIP(addr)
				if ip == nil || ip.To4() == nil {
					continue
				}
				octets := strings.Split(ip.To4().String(), ".")
				if len(octets) == 4 && octets[0] == "100" {
					if second, err := strconv.Atoi(octets[1]); err == nil && second >= 64 && second <= 127 {
						return ip.To4().String()
					}
				}
			}
		}
	}
	return ""
}

func runOutput(timeout time.Duration, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	done := make(chan struct{})
	var out []byte
	var err error
	go func() {
		out, err = cmd.Output()
		close(done)
	}()
	select {
	case <-done:
		return string(out), err
	case <-time.After(timeout):
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-done
		return "", errors.New("timeout")
	}
}
