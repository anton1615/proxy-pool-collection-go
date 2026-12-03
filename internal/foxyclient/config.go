package foxyclient

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	defaultListener         = "127.0.0.1:1080"
	defaultGuardian         = "https://vpn.mozilla.org"
	defaultAPITimeout       = 30 * time.Second
	defaultHandshakeTimeout = 10 * time.Second
	defaultMaxConns         = 256
	defaultUpstreamConns    = 1
	envGuardian             = "FOXYVPN_GUARDIAN"
)

// Config is the frozen foxy-backend worker contract plus the accepted Python
// CLI flags that the shipped unit files pass through.
type Config struct {
	SessionToken     string
	Listen           string
	StatusFile       string
	Proxy            string
	Country          string
	Guardian         string
	HTTP3            bool
	HandshakeTimeout time.Duration
	UpstreamConns    int
	IdleTimeout      time.Duration
	MaxConns         int
	APITimeout       time.Duration
	APIProxy         string
	ProxyStateFile   string
	LogLevel         string

	// Test seams; unset in production.
	fxaBase     string
	insecureTLS bool
}

// FlagSet builds the foxy-backend flag set. Tests use it with a discarded
// output writer; Main uses os.Stderr like the Python CLI.
func FlagSet(out io.Writer) (*flag.FlagSet, *Config) {
	cfg := &Config{
		Listen:           defaultListener,
		HandshakeTimeout: defaultHandshakeTimeout,
		UpstreamConns:    defaultUpstreamConns,
		MaxConns:         defaultMaxConns,
		APITimeout:       defaultAPITimeout,
	}
	fs := flag.NewFlagSet("foxy-backend", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.StringVar(&cfg.SessionToken, "session-token", "", "file with one FxA session token per line")
	fs.StringVar(&cfg.Listen, "listen", defaultListener, "local SOCKS5 listen address (host:port or [ipv6]:port)")
	fs.StringVar(&cfg.StatusFile, "status-file", "", "path to write the JSON status file describing proxy-pass health")
	fs.StringVar(&cfg.Proxy, "proxy", "", "exact upstream proxy host:port (mutually exclusive with --country)")
	fs.StringVar(&cfg.Country, "country", "", "two-letter country code to select an upstream proxy; defaults to REC")
	fs.StringVar(&cfg.Guardian, "guardian", "", "Guardian (Mozilla VPN control plane) endpoint")
	fs.BoolVar(&cfg.HTTP3, "http3", false, "use HTTP/3 (QUIC over UDP) instead of HTTP/2 for the upstream tunnel")
	fs.Var(secondsValue{&cfg.HandshakeTimeout}, "handshake-timeout", "upstream TLS/HTTP2 handshake timeout in seconds (or a Go duration)")
	fs.IntVar(&cfg.UpstreamConns, "upstream-conns", defaultUpstreamConns, "number of upstream sessions to pool (>1 enables client-IP affinity)")
	fs.Var(secondsValue{&cfg.IdleTimeout}, "idle-timeout", "idle connection timeout in seconds, 0 disables it (or a Go duration)")
	fs.IntVar(&cfg.MaxConns, "max-conns", defaultMaxConns, "maximum concurrent client connections; 0 disables the limit")
	fs.Var(secondsValue{&cfg.APITimeout}, "timeout", "control-plane request timeout in seconds (or a Go duration)")
	fs.StringVar(&cfg.APIProxy, "api-proxy", "", "proxy URL used only for FxA/Guardian/Remote-Settings calls")
	fs.StringVar(&cfg.ProxyStateFile, "proxy-state-file", "", "path to persist the selected upstream proxy across restarts")
	fs.StringVar(&cfg.LogLevel, "log-level", "info", "log level: debug, info, warn, error")
	fs.Bool("verbose", false, "shorthand for --log-level debug")
	fs.String("log-format", "text", "log output format: text or json")
	return fs, cfg
}

// secondsValue accepts the Python CLI's bare numeric seconds and a Go
// duration string, so shipped unit files are drop-in compatible.
type secondsValue struct{ d *time.Duration }

func (v secondsValue) String() string {
	if v.d == nil {
		return "0"
	}
	return v.d.String()
}

func (v secondsValue) Set(raw string) error {
	if f, err := strconv.ParseFloat(raw, 64); err == nil {
		*v.d = time.Duration(f * float64(time.Second))
		return nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("invalid duration %q", raw)
	}
	*v.d = d
	return nil
}

func (c *Config) normalize() error {
	if c.Guardian == "" {
		c.Guardian = os.Getenv(envGuardian)
	}
	if c.Guardian == "" {
		c.Guardian = defaultGuardian
	}
	if c.Proxy != "" && c.Country != "" {
		return fmt.Errorf("--proxy and --country are mutually exclusive")
	}
	if c.UpstreamConns < 1 {
		return fmt.Errorf("--upstream-conns must be >= 1")
	}
	if c.MaxConns < 0 {
		return fmt.Errorf("--max-conns must be >= 0 (0 disables the limit)")
	}
	if c.IdleTimeout < 0 {
		return fmt.Errorf("--idle-timeout must not be negative")
	}
	if c.HandshakeTimeout <= 0 {
		return fmt.Errorf("--handshake-timeout must be positive")
	}
	if c.APITimeout <= 0 {
		c.APITimeout = defaultAPITimeout
	}
	if c.Listen == "" {
		c.Listen = defaultListener
	}
	return nil
}

// ListenParts splits a host:port or [ipv6]:port listen value. An empty host
// means "listen on all interfaces", matching Go's net.Listen passthrough.
func ListenParts(listen string) (host string, port int, err error) {
	var portStr string
	if strings.HasPrefix(listen, "[") {
		end := strings.Index(listen, "]")
		if end == -1 || !strings.HasPrefix(listen[end+1:], ":") {
			return "", 0, fmt.Errorf("invalid --listen value %q, expected host:port or [ipv6]:port", listen)
		}
		host = listen[1:end]
		portStr = listen[end+2:]
	} else {
		idx := strings.LastIndex(listen, ":")
		if idx < 0 {
			return "", 0, fmt.Errorf("invalid --listen value %q, expected host:port", listen)
		}
		host, portStr = listen[:idx], listen[idx+1:]
	}
	port, err = strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return "", 0, fmt.Errorf("invalid --listen value %q, expected host:port", listen)
	}
	return host, port, nil
}
