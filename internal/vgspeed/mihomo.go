package vgspeed

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// CfgItem is one node's name and harvested proxy block.
type CfgItem struct {
	Name  string
	Block string
}

// Peer is the worker's /api/peer payload.
type Peer struct {
	Name string
	YAML string
}

// FetchPeer asks the serving worker for one node's exact mihomo block.
func FetchPeer(ctx context.Context, cfg Config, rt *Runtime, ip string) (*Peer, string) {
	rawurl := cfg.PeerURL + "?ip=" + pyQuote(ip)
	body, err := HTTPText(ctx, rt, rawurl, 30*time.Second, UserAgent)
	if err != nil {
		if msg := err.Error(); strings.HasPrefix(msg, "HTTP ") {
			return nil, msg
		}
		return nil, fmt.Sprintf("%T: %s", err, truncate(err.Error(), 120))
	}
	var data map[string]any
	if err := json.Unmarshal([]byte(body), &data); err != nil {
		return nil, fmt.Sprintf("%T: %s", err, truncate(err.Error(), 120))
	}
	name := anyStr(data["name"])
	yaml := anyStr(data["yaml"])
	if name == "" || yaml == "" {
		return nil, "malformed peer payload"
	}
	return &Peer{Name: name, YAML: yaml}, ""
}

// BuildCfg renders the one mihomo config: one select group + mixed listener
// per node, and an SRC-PORT rule binding each listener to its own group.
func BuildCfg(items []CfgItem, basePort int) string {
	var proxies strings.Builder
	for _, it := range items {
		proxies.WriteString("\n")
		proxies.WriteString(strings.Trim(it.Block, "\n"))
	}
	proxies.WriteString("\n")
	var groups, listeners, rules strings.Builder
	for i, it := range items {
		name := it.Name
		g := fmt.Sprintf("SP-G%d", i+1)
		p := basePort + i
		fmt.Fprintf(&groups, "  - name: \"%s\"\n    type: select\n    proxies: [\"%s\"]\n", g, name)
		fmt.Fprintf(&listeners, "  - name: \"SPL%d\"\n    type: mixed\n    port: %d\n"+
			"    proxy: \"%s\"\n    udp: true\n", i+1, p, g)
		fmt.Fprintf(&rules, "  - SRC-PORT,%d,%s\n", p, g)
	}
	return "mode: rule\nlog-level: warning\nipv6: false\ngeodata-mode: false\ngeox-url: {}\n" +
		"find-process-mode: off\n" +
		"proxies:\n" + proxies.String() +
		"proxy-groups:\n" + groups.String() +
		"listeners:\n" + listeners.String() +
		"rules:\n" + rules.String() + "  - MATCH,DIRECT\n"
}

// RenderBlock rewrites the per-node lines of a harvested proxy block.
func RenderBlock(tmpl, name, ip string, port int, proto string) string {
	var out []string
	for _, line := range strings.Split(tmpl, "\n") {
		st := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(st, "- name:"):
			out = append(out, fmt.Sprintf("  - name: \"%s\"", name))
		case strings.HasPrefix(st, "server:"):
			out = append(out, "    server: "+ip)
		case strings.HasPrefix(st, "port:"):
			out = append(out, fmt.Sprintf("    port: %d", port))
		case strings.HasPrefix(st, "proto:"):
			out = append(out, "    proto: "+proto)
		case strings.HasPrefix(st, "#"):
			out = append(out, "    # daemon-local block (alive-nodes.json)")
		default:
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// LoadGPCfg reads the hub's published shared GP OpenVPN config.
func LoadGPCfg(path string) map[string]any {
	data, err := os.ReadFile(path)
	if err != nil {
		return map[string]any{}
	}
	var out map[string]any
	if json.Unmarshal(data, &out) != nil || out == nil {
		return map[string]any{}
	}
	return out
}

// GPTemplateFromCfg builds the local GP proxy block from the shared config.
// gp nodes only enter the KV after a verified speed, so /api/peer can never
// serve their block.
func GPTemplateFromCfg(cfg map[string]any) string {
	ca := strings.TrimSpace(anyStr(cfg["ca"]))
	username := anyStr(cfg["username"])
	password := anyStr(cfg["password"])
	if ca == "" || username == "" || password == "" {
		return ""
	}
	proto := "udp"
	if strings.ToLower(anyStr(cfg["proto"])) == "tcp" {
		proto = "tcp"
	}
	port, ok := toInt(cfg["port"])
	if !ok || port == 0 {
		port = 443
	}
	cipher := anyStr(cfg["cipher"])
	if cipher == "" {
		cipher = "AES-128-CBC"
	}
	auth := anyStr(cfg["auth"])
	if auth == "" {
		auth = "SHA1"
	}
	lines := []string{
		`  - name: "gp-template"`,
		"    type: openvpn",
		"    server: 0.0.0.0",
		fmt.Sprintf("    port: %d", port),
		"    proto: " + proto,
		"    udp: true",
		"    cipher: " + cipher,
		"    auth: " + auth,
		"    mtu: 1100",
		"    ping: 10",
		"    ca: |",
	}
	for _, ln := range strings.Split(strings.ReplaceAll(ca, "\r\n", "\n"), "\n") {
		lines = append(lines, "      "+ln)
	}
	lines = append(lines, "    username: "+username, "    password: "+password)
	return strings.Join(lines, "\n") + "\n"
}

// HarvestTemplates caches one plain and one gp proxy block so the daemon can
// render blocks locally from alive-nodes.json.
func HarvestTemplates(ctx context.Context, cfg Config, rt *Runtime, candidates [][2]any) map[string]string {
	_ = os.MkdirAll(cfg.WorkDir, 0o755)
	got := map[string]string{}
	plainSeen, gpSeen := false, false
	for _, cand := range candidates {
		if plainSeen && gpSeen {
			break
		}
		ip, _ := cand[0].(string)
		isGP, _ := cand[1].(bool)
		peer, _ := FetchPeer(ctx, cfg, rt, ip)
		if peer == nil || !strings.Contains(peer.YAML, "type: openvpn") {
			continue
		}
		key := "plain"
		if isGP {
			key = "gp"
		}
		if _, exists := got[key]; exists {
			continue
		}
		got[key] = peer.YAML
		_ = os.WriteFile(filepath.Join(cfg.WorkDir, "template-"+key+".yaml"), []byte(peer.YAML), 0o644)
		if key == "gp" {
			gpSeen = true
		} else {
			plainSeen = true
		}
	}
	if _, ok := got["gp"]; !ok {
		if local := GPTemplateFromCfg(LoadGPCfg(cfg.GPCfg)); local != "" {
			got["gp"] = local
			_ = os.WriteFile(filepath.Join(cfg.WorkDir, "template-gp.yaml"), []byte(local), 0o644)
			rt.logf("batch: gp template built locally from %s", cfg.GPCfg)
		}
	}
	for _, key := range []string{"plain", "gp"} {
		if _, ok := got[key]; ok {
			continue
		}
		if data, err := os.ReadFile(filepath.Join(cfg.WorkDir, "template-"+key+".yaml")); err == nil {
			got[key] = string(data)
		}
	}
	return got
}

// StartMihomo launches the child and waits the startup delay. It returns the
// process, or an error string with the log tail when the child already exited.
func StartMihomo(ctx context.Context, cfg Config, rt *Runtime, cfgPath, logPath string) (Proc, string) {
	_ = os.MkdirAll(cfg.WorkDir, 0o755)
	proc, err := rt.runner().Start(ctx, cfg.Mihomo, []string{"-f", cfgPath, "-d", cfg.WorkDir}, logPath, cfg.WorkDir)
	if err != nil {
		return nil, fmt.Sprintf("mihomo start failed: %v", err)
	}
	wait := cfg.MihomoStartup
	if wait == 0 {
		wait = rt.MihomoStartup
	}
	if wait > 0 {
		rt.sleep(wait)
	}
	if !proc.Alive() {
		code, tail := proc.ExitCode(), proc.Tail(3)
		proc.Stop(0)
		return nil, fmt.Sprintf("mihomo exited rc=%d :: %s", code, tail)
	}
	return proc, ""
}

// StopMihomo terminates the child (SIGTERM, then SIGKILL after the grace).
func StopMihomo(proc Proc) {
	if proc == nil {
		return
	}
	proc.Stop(8 * time.Second)
}

func toInt(v any) (int, bool) {
	switch x := v.(type) {
	case float64:
		return int(x), true
	case int:
		return x, true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}
