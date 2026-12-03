package vgspeed

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildCfgGolden(t *testing.T) {
	got := BuildCfg([]CfgItem{
		{Name: "A", Block: "  - name: \"A\"\n    type: openvpn"},
		{Name: "B", Block: "  - name: \"B\"\n    type: openvpn"},
	}, 34000)
	want := `mode: rule
log-level: warning
ipv6: false
geodata-mode: false
geox-url: {}
find-process-mode: off
proxies:

  - name: "A"
    type: openvpn
  - name: "B"
    type: openvpn
proxy-groups:
  - name: "SP-G1"
    type: select
    proxies: ["A"]
  - name: "SP-G2"
    type: select
    proxies: ["B"]
listeners:
  - name: "SPL1"
    type: mixed
    port: 34000
    proxy: "SP-G1"
    udp: true
  - name: "SPL2"
    type: mixed
    port: 34001
    proxy: "SP-G2"
    udp: true
rules:
  - SRC-PORT,34000,SP-G1
  - SRC-PORT,34001,SP-G2
  - MATCH,DIRECT
`
	if got != want {
		t.Fatalf("cfg mismatch:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestRenderBlock(t *testing.T) {
	tmpl := "  - name: \"old\"\n    type: openvpn\n    server: 9.9.9.9\n" +
		"    port: 1194\n    proto: tcp\n    # old comment\n    cipher: AES\n"
	got := RenderBlock(tmpl, "VG-JP-1.2.3.4", "1.2.3.4", 443, "udp")
	for _, want := range []string{
		`  - name: "VG-JP-1.2.3.4"`,
		"    server: 1.2.3.4",
		"    port: 443",
		"    proto: udp",
		"    # daemon-local block (alive-nodes.json)",
		"    cipher: AES",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "old") {
		t.Fatalf("old name kept: %s", got)
	}
}

func TestGPTemplateFromCfg(t *testing.T) {
	cfg := map[string]any{
		"ca": "CA-LINE1\nCA-LINE2", "username": "u", "password": "p",
		"port": float64(1194), "proto": "tcp", "cipher": "AES-256-CBC", "auth": "SHA256",
	}
	got := GPTemplateFromCfg(cfg)
	for _, want := range []string{
		`  - name: "gp-template"`, "    port: 1194", "    proto: tcp",
		"    cipher: AES-256-CBC", "    auth: SHA256", "    ca: |",
		"      CA-LINE1", "      CA-LINE2", "    username: u", "    password: p",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if GPTemplateFromCfg(map[string]any{"username": "u"}) != "" {
		t.Fatal("missing ca must produce no template")
	}
	defaults := GPTemplateFromCfg(map[string]any{"ca": "c", "username": "u", "password": "p"})
	if !strings.Contains(defaults, "    port: 443") ||
		!strings.Contains(defaults, "    cipher: AES-128-CBC") ||
		!strings.Contains(defaults, "    auth: SHA1") ||
		!strings.Contains(defaults, "    proto: udp") {
		t.Fatalf("defaults not applied:\n%s", defaults)
	}
}

func TestHarvestTemplatesAndCache(t *testing.T) {
	cfg := Defaults()
	cfg.WorkDir = t.TempDir()
	cfg.GPCfg = filepath.Join(t.TempDir(), "gp.json")
	if err := os.WriteFile(cfg.GPCfg, []byte(`{"ca":"CA","username":"u","password":"p","port":443}`), 0o644); err != nil {
		t.Fatal(err)
	}
	rt := testRuntime()
	plain := "  - name: \"peer\"\n    type: openvpn\n    server: 1.1.1.1\n"
	rt.HTTP = fakeHTTP(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.RawQuery, "ip=1.1.1.1") {
			return jsonResponse(200, `{"name":"peer","yaml":"  - name: \"peer\"\n    type: openvpn\n    server: 1.1.1.1\n"}`), nil
		}
		return jsonResponse(404, `{}`), nil
	})
	got := HarvestTemplates(context.Background(), cfg, rt, [][2]any{{"1.1.1.1", false}})
	if got["plain"] != plain {
		t.Fatalf("plain=%q", got["plain"])
	}
	if !strings.Contains(got["gp"], `name: "gp-template"`) {
		t.Fatalf("gp=%q", got["gp"])
	}
	for _, name := range []string{"template-plain.yaml", "template-gp.yaml"} {
		if _, err := os.Stat(filepath.Join(cfg.WorkDir, name)); err != nil {
			t.Errorf("cache %s: %v", name, err)
		}
	}
}

func TestStartMihomoRunningAndExited(t *testing.T) {
	cfg := Defaults()
	cfg.WorkDir = t.TempDir()
	cfg.MihomoStartup = 0
	rt := testRuntime()
	proc := &procStub{alive: true}
	rs := &runnerStub{startFn: func(context.Context, string, []string, string, string) (Proc, error) {
		return proc, nil
	}}
	rt.Runner = rs
	got, errText := StartMihomo(context.Background(), cfg, rt, "/tmp/x.yaml", "/tmp/x.log")
	if got == nil || errText != "" {
		t.Fatalf("proc=%v err=%q", got, errText)
	}
	StopMihomo(got)
	if !proc.stopped {
		t.Fatal("StopMihomo did not stop the child")
	}

	rt.Runner = &runnerStub{startFn: func(context.Context, string, []string, string, string) (Proc, error) {
		return &procStub{alive: false, code: 1, tail: "boom"}, nil
	}}
	got, errText = StartMihomo(context.Background(), cfg, rt, "/tmp/x.yaml", "/tmp/x.log")
	if got != nil {
		t.Fatal("exited mihomo must not be returned")
	}
	if !strings.Contains(errText, "rc=1") || !strings.Contains(errText, "boom") {
		t.Fatalf("err=%q", errText)
	}
}
