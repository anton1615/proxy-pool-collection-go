// Command ppc is the multi-call binary for the proxy pool collection.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/anton1615/proxy-pool-collection-go/internal/adguard"
	"github.com/anton1615/proxy-pool-collection-go/internal/foxy"
	"github.com/anton1615/proxy-pool-collection-go/internal/foxyclient"
	"github.com/anton1615/proxy-pool-collection-go/internal/genprovider"
	"github.com/anton1615/proxy-pool-collection-go/internal/mockfoxy"
	"github.com/anton1615/proxy-pool-collection-go/internal/mockup"
	"github.com/anton1615/proxy-pool-collection-go/internal/parity"
	"github.com/anton1615/proxy-pool-collection-go/internal/poolcfg"
	"github.com/anton1615/proxy-pool-collection-go/internal/register"
	"github.com/anton1615/proxy-pool-collection-go/internal/urn"
	"github.com/anton1615/proxy-pool-collection-go/internal/urnhub"
	"github.com/anton1615/proxy-pool-collection-go/internal/urnspeed"
	"github.com/anton1615/proxy-pool-collection-go/internal/vghub"
	"github.com/anton1615/proxy-pool-collection-go/internal/vgspeed"
	"github.com/anton1615/proxy-pool-collection-go/internal/webui"
	"github.com/anton1615/proxy-pool-collection-go/internal/ws"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "foxy":
		runFoxy(os.Args[2:])
	case "urn":
		runURN(os.Args[2:])
	case "rotate-urn":
		runRotateURN(os.Args[2:])
	case "vpngate-hub":
		os.Exit(vghub.Main(os.Args[2:], vghub.Defaults()))
	case "vpngate-speed":
		os.Exit(vgspeed.Main())
	case "urn-hub":
		runUrnHub(os.Args[2:])
	case "urn-speed":
		runUrnSpeed(os.Args[2:])
	case "ws":
		runWS(os.Args[2:])
	case "adguard":
		runAdguard(os.Args[2:])
	case "foxy-backend":
		os.Exit(foxyclient.Main(os.Args[2:]))
	case "foxy-probe":
		runFoxyProbe(os.Args[2:])
	case "register":
		runRegister(os.Args[2:])
	case "gen-provider":
		runGenProvider(os.Args[2:])
	case "webui":
		runWebui(os.Args[2:])
	case "mock-foxy-backend":
		fs := flag.NewFlagSet("mock-foxy-backend", flag.ExitOnError)
		listen := fs.String("listen", "127.0.0.1:0", "SOCKS listen address")
		status := fs.String("status-file", "", "status JSON path")
		// The pool always passes these; the mock ignores them.
		fs.String("session-token", "", "ignored")
		fs.String("proxy", "", "ignored")
		fs.String("country", "", "ignored")
		fs.Parse(os.Args[2:])
		if err := mockfoxy.Run(*listen, *status); err != nil {
			fmt.Fprintln(os.Stderr, "mock-foxy-backend:", err)
			os.Exit(1)
		}
	case "parity":
		runParity(os.Args[2:])
	case "mock-upstream":
		port := 8080
		if len(os.Args) > 2 {
			if n, err := strconv.Atoi(os.Args[2]); err == nil {
				port = n
			}
		}
		if err := mockup.Run(port); err != nil {
			fmt.Fprintln(os.Stderr, "mock-upstream:", err)
			os.Exit(1)
		}
	case "version":
		fmt.Println(version)
	default:
		usage()
		os.Exit(2)
	}
}

func runFoxy(args []string) {
	fs := flag.NewFlagSet("foxy", flag.ExitOnError)
	var opt foxy.Options
	fs.StringVar(&opt.Pool, "pool", "pool.txt", "token pool file, one session token per line")
	fs.StringVar(&opt.PoolDir, "pool-dir", "", "state directory")
	fs.StringVar(&opt.DB, "db", "", "sqlite database path")
	fs.StringVar(&opt.FoxyBin, "foxyvpn", "", "foxyvpn client binary")
	fs.BoolVar(&opt.GoBackend, "go-backend", false, "spawn this binary's foxy-backend worker instead of FoxyBin")
	fs.StringVar(&opt.APIHost, "api-host", "127.0.0.1", "API bind host")
	fs.StringVar(&opt.BindHost, "bind-host", "", "client bind host (default: detected)")
	fs.IntVar(&opt.APIPort, "api-port", 8080, "API port")
	fs.StringVar(&opt.UIToken, "ui-token", "", "UI path token")
	fs.IntVar(&opt.PublicBase, "public-port-base", 20000, "first client port")
	fs.DurationVar(&opt.IdleTTL, "idle-ttl", time.Hour, "park a backend after this much idle time; 0 disables")
	fs.IntVar(&opt.InternalBase, "internal-port-base", 30000, "first backend port")
	fs.StringVar(&opt.AuthDir, "auth-dir", "", "FxA credentials directory")
	fs.Parse(args)
	if !lazyStart("foxy") {
		opt.IdleTTL = 0
	}
	if opt.BindHost == "" {
		opt.BindHost = foxy.DetectBindHost()
		if opt.BindHost == "" {
			fmt.Fprintln(os.Stderr, "foxy: no tailnet or LAN IPv4 found; pass --bind-host")
			os.Exit(2)
		}
	}
	pool, err := foxy.New(opt)
	if err != nil {
		fmt.Fprintln(os.Stderr, "foxy:", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := pool.Run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "foxy:", err)
		os.Exit(1)
	}
}

func runRegister(args []string) {
	fs := flag.NewFlagSet("register", flag.ExitOnError)
	state := fs.String("state", envOr("SHARED_MIHOMO_REG_STATE", "register.json"), "state file")
	api := fs.String("api", envOr("SHARED_MIHOMO_API", "http://127.0.0.1:7910"), "mihomo controller")
	bind := fs.String("bind", envOr("SHARED_MIHOMO_REG_BIND", "127.0.0.1"), "API bind")
	port := fs.Int("port", envInt("SHARED_MIHOMO_REG_PORT", 8095), "API port")
	base := fs.Int("port-base", envInt("SHARED_MIHOMO_PORT_BASE", 7911), "first proxy port")
	end := fs.Int("port-end", envInt("SHARED_MIHOMO_PORT_END", 7951), "proxy port end (exclusive)")
	host := fs.String("advertise", envOr("SHARED_MIHOMO_ADVERTISE", ""), "host named in each answer's proxy URL (default: the controller host)")
	cooldown := fs.String("cooldown", envOr("SHARED_MIHOMO_COOLDOWN_STATE", ""), "cooldown state file (default: cooldown.json next to --state)")
	alive := fs.String("alive-nodes", envOr("SHARED_MIHOMO_ALIVE_NODES", ""), "alive node list")
	fs.Parse(args)
	opt := register.Options{State: *state, Cooldown: *cooldown, AliveNodes: *alive,
		API: *api, APIHost: *host, Bind: *bind, Port: *port,
		ReqGrace: envFloat("KILL_REQ_GRACE", 30), RespGrace: envFloat("KILL_RESP_GRACE", 15)}
	for p := *base; p < *end; p++ {
		opt.Ports = append(opt.Ports, p)
	}
	if err := register.New(opt).Run(); err != nil {
		fmt.Fprintln(os.Stderr, "register:", err)
		os.Exit(1)
	}
}

func runGenProvider(args []string) {
	fs := flag.NewFlagSet("gen-provider", flag.ExitOnError)
	opt := genprovider.Defaults()
	fs.StringVar(&opt.Source, "source", envOr("SHARED_MIHOMO_NODES", opt.Source), "hub node list")
	fs.StringVar(&opt.Out, "out", envOr("SHARED_MIHOMO_PROVIDER", opt.Out), "provider yaml")
	fs.StringVar(&opt.API, "api", envOr("SHARED_MIHOMO_API", opt.API), "mihomo controller")
	fs.StringVar(&opt.OVPN, "ovpn-template", envOr("SHARED_MIHOMO_OVPN_TEMPLATE", opt.OVPN), "openvpn template json")
	fs.StringVar(&opt.GPCfg, "gp-config", envOr("SHARED_MIHOMO_GPCFG", opt.GPCfg), "giamping shared config (SHARED_MIHOMO_GPCFG)")
	fs.Parse(args)
	// Always exit 0: a failed hook must not mark the hub unit failed.
	_ = genprovider.Generate(opt)
}

func runParity(args []string) {
	fs := flag.NewFlagSet("parity", flag.ExitOnError)
	a := fs.String("a", "", "surface A base URL")
	b := fs.String("b", "", "surface B base URL")
	var raw []string
	fs.Func("case", "route to compare: \"[METHOD] /path\" (repeatable)", func(v string) error {
		raw = append(raw, v)
		return nil
	})
	mask := fs.String("mask", "updated_at,ts,serverlist_age,pid,port,public_port", "JSON keys to ignore")
	fs.Parse(args)
	if *a == "" || *b == "" || len(raw) == 0 {
		fmt.Fprintln(os.Stderr, "parity: --a, --b and at least one --case required")
		os.Exit(2)
	}
	var cases []parity.Case
	for _, r := range raw {
		c, err := parity.ParseCase(r)
		if err != nil {
			fmt.Fprintln(os.Stderr, "parity:", err)
			os.Exit(2)
		}
		cases = append(cases, c)
	}
	diffs, err := parity.Compare(context.Background(), *a, *b, cases, parity.Options{Mask: strings.Split(*mask, ",")})
	if err != nil {
		fmt.Fprintln(os.Stderr, "parity:", err)
		os.Exit(1)
	}
	for _, d := range diffs {
		out, _ := json.MarshalIndent(d, "", " ")
		fmt.Println(string(out))
	}
	if len(diffs) > 0 {
		os.Exit(1)
	}
	fmt.Printf("parity: %d case(s) identical\n", len(cases))
}

func runURN(args []string) {
	opt, err := urn.ParseArgs(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "urn:", err)
		os.Exit(2)
	}
	if !lazyStart("urn") {
		opt.IdleTTL = 0
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := urn.Run(ctx, opt); err != nil {
		fmt.Fprintln(os.Stderr, "urn:", err)
		os.Exit(1)
	}
}

func runRotateURN(args []string) {
	fs := flag.NewFlagSet("rotate-urn", flag.ExitOnError)
	api := fs.String("api", envOr("URN_API", "http://127.0.0.1:8090"), "urn pool API base")
	uid := fs.String("uid", envOr("URN_UID", ""), "client uid to rotate")
	timeout := fs.Duration("timeout", 180*time.Second, "per-request timeout")
	fs.Parse(args)
	if *uid == "" {
		fmt.Fprintln(os.Stderr, "rotate-urn: --uid required")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	hc := &http.Client{Timeout: *timeout}
	res, err := urn.RotateURN(ctx, hc, *api, *uid)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rotate-urn:", err)
		os.Exit(1)
	}
	out, _ := json.Marshal(map[string]any{"uid": res.UID, "country": res.Country,
		"proxy": res.Proxy, "port": res.Port, "backend_alive": res.BackendAlive})
	fmt.Println(string(out))
}

func runUrnHub(args []string) {
	fs := flag.NewFlagSet("urn-hub", flag.ExitOnError)
	dir := fs.String("dir", ".", "directory holding hub.sqlite, pool.txt and hub-open.json")
	db := fs.String("hub-db", "", "hub.sqlite path override")
	pool := fs.String("pool", "", "seedphrase pool path override")
	open := fs.String("open", "", "hub-open.json path override")
	apiBase := fs.String("api-base", "", "URnetwork API base override")
	fs.Parse(args)
	cfg := urnhub.Default(*dir)
	if *db != "" {
		cfg.DBPath = *db
	}
	if *pool != "" {
		cfg.PoolPath = *pool
	}
	if *open != "" {
		cfg.OpenPath = *open
	}
	if *apiBase != "" {
		cfg.APIBase = *apiBase
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	_, err := urnhub.Round(ctx, cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "urn-hub:", err)
		os.Exit(1)
	}
}

func runUrnSpeed(args []string) {
	fs := flag.NewFlagSet("urn-speed", flag.ExitOnError)
	dir := fs.String("dir", ".", "directory holding hub.sqlite and pool files")
	db := fs.String("hub-db", "", "hub.sqlite path override")
	poolDB := fs.String("pool-db", "", "urn pool db.sqlite path override")
	urnproxy := fs.String("urnproxy", "", "urnproxy binary")
	portBase := fs.Int("port-base", 0, "first scratch SOCKS port")
	workers := fs.Int("workers", 0, "parallel probes")
	fs.Parse(args)
	cfg := urnspeed.Default(*dir)
	if *db != "" {
		cfg.DBPath = *db
	}
	if *poolDB != "" {
		cfg.PoolDBPath = *poolDB
	}
	if *urnproxy != "" {
		cfg.Urnproxy = *urnproxy
	}
	if *portBase != 0 {
		cfg.PortBase = *portBase
	}
	if *workers != 0 {
		cfg.Workers = *workers
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := urnspeed.Run(ctx, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "urn-speed:", err)
		os.Exit(1)
	}
}

func runWS(args []string) {
	fs := flag.NewFlagSet("ws", flag.ExitOnError)
	base := fs.String("base", "", "pool state dir (default: cwd)")
	listen := fs.String("listen", "", "bind host (default: tailscale0 or loopback)")
	publicHost := fs.String("public-host", "", "host shown in socks/http links")
	port := fs.Int("port", 0, "API port (default 8094)")
	uiToken := fs.String("ui-token", "", "dashboard path token; empty disables UI")
	slotOffset := fs.Int("slot-offset", 0, "add to every slot/port number (shadow isolation)")
	tunBase := fs.Int("tun-base", 200, "tun device number base")
	fs.Parse(args)
	opt := ws.DefaultOptions()
	if *base != "" {
		opt = withWSBase(opt, *base)
	}
	if *listen != "" {
		opt.BindHost = *listen
	}
	if *publicHost != "" {
		opt.PublicHost = *publicHost
	}
	if *port != 0 {
		opt.APIPort = *port
	}
	if *uiToken != "" {
		opt.UIToken = *uiToken
	}
	opt.SlotOffset = *slotOffset
	opt.TunBase = *tunBase
	if !lazyStart("ws") {
		opt.IdleTTL = 0
	}
	srv, err := ws.New(opt)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ws:", err)
		os.Exit(1)
	}
	if err := srv.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "ws:", err)
		os.Exit(1)
	}
}

func withWSBase(opt ws.Options, base string) ws.Options {
	opt.Base = base
	opt.StatePath = filepath.Join(base, "state.json")
	opt.Inbox = filepath.Join(base, "inbox")
	opt.AccDir = filepath.Join(base, "accounts")
	opt.Serverlist = filepath.Join(base, "serverlist.json")
	opt.Template = filepath.Join(base, "template.udp")
	opt.LogDir = filepath.Join(base, "logs")
	opt.ConfDir = filepath.Join(base, "conf")
	return opt
}

func runFoxyProbe(args []string) {
	fs := flag.NewFlagSet("foxy-probe", flag.ExitOnError)
	token := fs.String("token", "", "FxA session token (hex)")
	tokenFile := fs.String("token-file", "", "file with one token per line; first is used")
	guardian := fs.String("guardian", envOr("FOXYVPN_GUARDIAN", foxyclient.New().Guardian), "Guardian endpoint")
	fs.Parse(args)
	tok := foxyclient.SessionToken(*token)
	if tok == "" && *tokenFile != "" {
		data, err := os.ReadFile(*tokenFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "foxy-probe:", err)
			os.Exit(2)
		}
		for _, line := range strings.Split(string(data), "\n") {
			if t := foxyclient.SessionToken(line); t != "" {
				tok = t
				break
			}
		}
	}
	if tok == "" {
		fmt.Fprintln(os.Stderr, "foxy-probe: --token or --token-file required")
		os.Exit(2)
	}
	c := foxyclient.New()
	c.Guardian = *guardian
	access, err := c.OAuth(tok)
	if err != nil {
		fmt.Fprintln(os.Stderr, "foxy-probe:", err)
		os.Exit(1)
	}
	q, err := c.FetchQuota(access)
	if err != nil {
		fmt.Fprintln(os.Stderr, "foxy-probe:", err)
		os.Exit(1)
	}
	out, _ := json.Marshal(map[string]any{"quota_max": q.Max,
		"quota_left": q.Left, "quota_reset": q.Reset})
	fmt.Println(string(out))
}

func runWebui(args []string) {
	fs := flag.NewFlagSet("webui", flag.ExitOnError)
	config := fs.String("config", envOr("PPC_CONFIG", ""), "shell config json")
	root := fs.String("root", ".", "checkout root holding webui/ and shared-mihomo/")
	fs.Parse(args)
	if err := webui.New(*config, *root).Run(); err != nil {
		fmt.Fprintln(os.Stderr, "webui:", err)
		os.Exit(1)
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// lazyStart is the pool's lazy start switch; a config the role cannot read
// stops it here.
func lazyStart(pool string) bool {
	on, err := poolcfg.LazyStart(pool)
	if err != nil {
		fmt.Fprintln(os.Stderr, pool+":", err)
		os.Exit(2)
	}
	if !on {
		fmt.Fprintf(os.Stderr, "%s: lazy start off (%s)\n", pool, poolcfg.Path())
	}
	return on
}

func envInt(key string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(key)); err == nil {
		return v
	}
	return def
}

func envFloat(key string, def float64) float64 {
	if v, err := strconv.ParseFloat(os.Getenv(key), 64); err == nil {
		return v
	}
	return def
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: ppc <command>")
	fmt.Fprintln(os.Stderr, "commands: foxy, foxy-probe, foxy-backend, urn, urn-hub, urn-speed, rotate-urn, ws, adguard, register, gen-provider, vpngate-hub, vpngate-speed, webui, mock-foxy-backend, parity, mock-upstream [port], version")
}

func runAdguard(args []string) {
	fs := flag.NewFlagSet("adguard", flag.ExitOnError)
	opt := adguard.DefaultOptions()
	state := fs.String("state", opt.StatePath, "state file (AG_STATE)")
	ledger := fs.String("ledger", opt.Ledger, "account ledger (AG_LEDGER)")
	nodes := fs.String("nodes", opt.NodeTable, "node table, address|sni per line (AG_NODES)")
	bind := fs.String("bind", opt.BindHost, "client and API bind host (AG_BIND_HOST)")
	public := fs.String("public", opt.PublicHost, "host named in the subscription (AG_PUBLIC_HOST)")
	port := fs.Int("port", opt.APIPort, "API port (AG_API_PORT)")
	base := fs.Int("port-base", opt.FrontBase, "first client port (AG_FRONT_BASE)")
	ttl := fs.Duration("idle-ttl", opt.IdleTTL, "park an idle relay after this long; 0 disables (AG_IDLE_TTL)")
	fs.Parse(args)
	opt.StatePath, opt.Ledger, opt.NodeTable = *state, *ledger, *nodes
	opt.BindHost, opt.PublicHost, opt.APIPort, opt.FrontBase = *bind, *public, *port, *base
	opt.IdleTTL = *ttl
	if !lazyStart("adguard") {
		opt.IdleTTL = 0
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := adguard.New(opt).Run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "adguard:", err)
		os.Exit(1)
	}
}
