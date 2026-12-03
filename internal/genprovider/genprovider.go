// Package genprovider renders the mihomo openvpn provider from the hub's
// published node list and hot-reloads the controller.
// Ported from shared-mihomo/mihomo/gen-provider.py.
package genprovider

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Options carry the Python env defaults.
type Options struct {
	Source  string
	GPCfg   string
	Out     string
	API     string
	OVPN    string
	LogSink func(string)
	HTTP    *http.Client
}

// GPCfg is the shared OpenVPN config for giamping nodes.
type GPCfg struct {
	CA       string `json:"ca"`
	Username string `json:"username"`
	Password string `json:"password"`
	Proto    string `json:"proto"`
	Cipher   string `json:"cipher"`
	Auth     string `json:"auth"`
}

// Node is one sanitized hub entry kept into the provider.
type Node struct {
	IP   string
	Port int
	Kind string // "t" tcp, "u" udp
	Sc   int
	Risk int
	CC   string
	PI   any
	SP   any
}

type rawNode struct {
	IP string          `json:"ip"`
	P  json.RawMessage `json:"p"`
	K  string          `json:"k"`
	Sc json.RawMessage `json:"sc"`
	R  json.RawMessage `json:"r"`
	CC string          `json:"cc"`
	PI json.RawMessage `json:"pi"`
	SP json.RawMessage `json:"sp"`
	F  string          `json:"f"`
}

// Defaults mirrors the script's env fallbacks.
func Defaults() Options {
	return Options{
		Source:  "/var/lib/vpngate-hub/publish/hub-nodes.json",
		Out:     "providers/hub-nodes.yaml",
		API:     "http://127.0.0.1:7910",
		GPCfg:   "/var/lib/vpngate-hub/publish/hub-gpcfg.json",
		OVPN:    "ovpn-template.json",
		LogSink: func(s string) { fmt.Fprintln(os.Stderr, s) },
		HTTP:    &http.Client{Timeout: 60 * time.Second}, // a hub reload on a busy host takes tens of seconds
	}
}

var (
	ipRe = regexp.MustCompile(`^[0-9.]+$`)
	ccRe = regexp.MustCompile(`[^A-Z]`)
)

// Clean applies the worker's clean rules: drop veto-only entries, non-proxy
// and non-hosting flags, non-IPv4, unknown proto, invalid port, risk > 50;
// then sort by (risk, -sc) and dedup by IP.
func Clean(raw []json.RawMessage) []Node {
	out := make([]Node, 0, len(raw))
	for _, item := range raw {
		var n rawNode
		if err := json.Unmarshal(item, &n); err != nil {
			continue
		}
		f := n.F
		if len(n.R) == 0 || string(n.R) == "null" {
			continue
		}
		if len(f) >= 2 && (f[0] == '1' || f[1] == '1') {
			continue
		}
		if !ipRe.MatchString(n.IP) {
			continue
		}
		if n.K != "t" && n.K != "u" && n.K != "g" {
			continue
		}
		risk, okRisk := intField(n.R)
		sc, okSc := intField(n.Sc)
		port, okPort := intField(n.P)
		if !okRisk || !okSc || !okPort || port <= 0 || port > 65535 || risk > 50 {
			continue
		}
		cc := ccRe.ReplaceAllString(strings.ToUpper(n.CC), "")
		if cc == "" {
			cc = "UN"
		}
		out = append(out, Node{IP: n.IP, Port: port, Kind: n.K, Sc: sc,
			Risk: risk, CC: cc, PI: pyNum(n.PI), SP: pyNum(n.SP)})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Risk != out[j].Risk {
			return out[i].Risk < out[j].Risk
		}
		return out[i].Sc > out[j].Sc
	})
	seen := map[string]bool{}
	dedup := out[:0]
	for _, n := range out {
		if seen[n.IP] {
			continue
		}
		seen[n.IP] = true
		dedup = append(dedup, n)
	}
	return dedup
}

// pyNum prints a node's pi or sp as the script's "%s" does. Python reads a whole
// number as an int and any other spelling as a float, whose repr keeps a point or an exponent.
func pyNum(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	switch {
	case s == "" || s == "null":
		return "None"
	case strings.HasPrefix(s, `"`) || !strings.ContainsAny(s, ".eE"):
		return strings.Trim(s, `"`)
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return s
	}
	s = strconv.FormatFloat(f, 'g', -1, 64)
	if !strings.ContainsAny(s, ".eE") {
		s += ".0"
	}
	return s
}

func intField(raw json.RawMessage) (int, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err == nil {
		return int(f), true
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	return n, err == nil
}

// Template is the runtime-supplied openvpn material.
type Template struct {
	Cipher string `json:"cipher"`
	Auth   string `json:"auth"`
	MTU    any    `json:"mtu"`
	Ping   any    `json:"ping"`
	CA     string `json:"ca"`
	Cert   string `json:"cert"`
	Key    string `json:"key"`
}

// Render produces the provider YAML line-for-line like the Python script.
func Render(nodes []Node, ovpn Template, gp *GPCfg) string {
	var b strings.Builder
	b.WriteString("proxies:")
	for _, n := range nodes {
		if n.Kind == "g" && gp == nil {
			// shortcut: Python leaves a broken partial entry when the gp
			// config is missing; drop the node instead (recorded diff).
			continue
		}
		kind := map[string]string{"t": "tcp", "u": "udp", "g": "gp"}[n.Kind]
		b.WriteString("\n  - name: VG-" + n.CC + "-" + n.IP)
		b.WriteString("\n    type: openvpn")
		b.WriteString("\n    server: " + n.IP)
		b.WriteString("\n    port: " + strconv.Itoa(n.Port))
		if n.Kind == "g" {
			proto := gp.Proto
			if proto == "" {
				proto = "udp"
			}
			b.WriteString("\n    proto: " + proto)
			b.WriteString("\n    udp: true")
			b.WriteString(fmt.Sprintf("\n    # %s sc=%d risk=%d ping=%v speed=%vMbps",
				kind, n.Sc, n.Risk, n.PI, n.SP))
			b.WriteString("\n    cipher: " + orDefault(gp.Cipher, ovpn.Cipher))
			b.WriteString("\n    auth: " + orDefault(gp.Auth, ovpn.Auth))
			b.WriteString("\n    mtu: 1100\n    ping: 10")
			writeBlock(&b, "ca", gp.CA)
			b.WriteString("\n    username: " + gp.Username)
			b.WriteString("\n    password: " + gp.Password)
			continue
		}
		proto := "udp"
		if n.Kind == "t" {
			proto = "tcp"
		}
		b.WriteString("\n    proto: " + proto)
		b.WriteString("\n    udp: true")
		b.WriteString(fmt.Sprintf("\n    # %s sc=%d risk=%d ping=%v speed=%vMbps",
			proto, n.Sc, n.Risk, n.PI, n.SP))
		b.WriteString("\n    cipher: " + ovpn.Cipher)
		b.WriteString("\n    auth: " + ovpn.Auth)
		if ovpn.MTU != nil {
			b.WriteString(fmt.Sprintf("\n    mtu: %v", ovpn.MTU))
		} else {
			b.WriteString("\n    mtu: 1100")
		}
		if ovpn.Ping != nil {
			b.WriteString(fmt.Sprintf("\n    ping: %v", ovpn.Ping))
		} else {
			b.WriteString("\n    ping: 10")
		}
		writeBlock(&b, "ca", ovpn.CA)
		writeBlock(&b, "cert", ovpn.Cert)
		writeBlock(&b, "key", ovpn.Key)
	}
	return b.String() + "\n"
}

func orDefault(v, def string) string {
	if v != "" {
		return v
	}
	return def
}

func writeBlock(b *strings.Builder, name, text string) {
	b.WriteString("\n    " + name + ": |")
	for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		b.WriteString("\n      " + line)
	}
}

// Generate runs one hook cycle; failures keep the previous provider file and
// never fail the unit (exit 0 parity).
func Generate(opt Options) error {
	if opt.HTTP == nil {
		opt.HTTP = &http.Client{Timeout: 60 * time.Second} // a hub reload on a busy host takes tens of seconds
	}
	nodes, err := loadClean(opt.Source)
	if err != nil {
		warn(opt, "provider generation failed ("+err.Error()+"); keeping previous file")
		return nil
	}
	if len(nodes) == 0 {
		warn(opt, "clean filter produced 0 nodes; keeping the previous provider")
		return nil
	}
	tpl, err := loadTemplate(opt.OVPN)
	if err != nil {
		warn(opt, "provider generation failed ("+err.Error()+"); keeping previous file")
		return nil
	}
	gp := loadGP(opt)
	if err := atomicWrite(opt.Out, Render(nodes, tpl, gp)); err != nil {
		warn(opt, "provider generation failed ("+err.Error()+"); keeping previous file")
		return nil
	}
	fmt.Fprintf(os.Stdout, "[shared-mihomo] provider updated: %d nodes -> %s\n", len(nodes), opt.Out)
	hotReload(opt)
	return nil
}

func loadClean(path string) ([]Node, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Nodes []json.RawMessage `json:"nodes"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	return Clean(doc.Nodes), nil
}

// loadGP returns nil and warns when the shared gp config is absent or partial.
func loadGP(opt Options) *GPCfg {
	if opt.GPCfg == "" {
		warn(opt, "gp config not configured, dropping gp nodes")
		return nil
	}
	data, err := os.ReadFile(opt.GPCfg)
	if err != nil {
		warn(opt, "gp config unreadable ("+err.Error()+"), dropping gp nodes")
		return nil
	}
	var gp GPCfg
	if err := json.Unmarshal(data, &gp); err != nil || gp.CA == "" ||
		gp.Username == "" || gp.Password == "" {
		warn(opt, "gp config incomplete, dropping gp nodes")
		return nil
	}
	return &gp
}

func loadTemplate(path string) (Template, error) {
	var t Template
	data, err := os.ReadFile(path)
	if err != nil {
		return t, err
	}
	err = json.Unmarshal(data, &t)
	return t, err
}

func atomicWrite(path, text string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".hub-nodes.*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(text); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func hotReload(opt Options) bool {
	req, err := http.NewRequest(http.MethodPut, opt.API+"/providers/proxies/hub", bytes.NewReader(nil))
	if err != nil {
		return false
	}
	resp, err := opt.HTTP.Do(req)
	if err != nil {
		warn(opt, "hot reload failed ("+err.Error()+"); mihomo keeps the previous provider")
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == 200 || resp.StatusCode == 204
}

func warn(opt Options, msg string) {
	if opt.LogSink != nil {
		opt.LogSink("[shared-mihomo] WARNING: " + msg)
	}
}
