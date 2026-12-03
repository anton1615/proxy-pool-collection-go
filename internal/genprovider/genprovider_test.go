package genprovider

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixtureNodes = `{"nodes":[
 {"ip":"1.2.3.4","p":1194,"k":"t","sc":50,"r":10,"cc":"jp","pi":40,"sp":12,"f":"00"},
 {"ip":"1.2.3.5","p":443,"k":"u","sc":60,"r":5,"cc":"us","pi":20,"sp":30,"f":"00"},
 {"ip":"1.2.3.5","p":443,"k":"u","sc":70,"r":5,"cc":"us","pi":20,"sp":30,"f":"00"},
 {"ip":"1.2.3.6","p":443,"k":"u","sc":1,"r":null,"cc":"us","f":"00"},
 {"ip":"1.2.3.7","p":443,"k":"u","sc":1,"r":51,"cc":"us","f":"00"},
 {"ip":"1.2.3.8","p":443,"k":"u","sc":1,"r":5,"cc":"us","f":"10"},
 {"ip":"1.2.3.9","p":443,"k":"u","sc":1,"r":5,"cc":"us","f":"01"},
 {"ip":"bad-ip","p":443,"k":"u","sc":1,"r":5,"cc":"us","f":"00"},
 {"ip":"1.2.3.10","p":0,"k":"u","sc":1,"r":5,"cc":"us","f":"00"},
 {"ip":"1.2.3.11","p":443,"k":"x","sc":1,"r":5,"cc":"us","f":"00"}
]}`

const fixtureTpl = `{"cipher":"AES-128-CBC","auth":"SHA1","mtu":1100,"ping":10,
 "ca":"CA-BODY","cert":"CERT","key":"KEY"}`

const wantYAML = `proxies:
  - name: VG-US-1.2.3.5
    type: openvpn
    server: 1.2.3.5
    port: 443
    proto: udp
    udp: true
    # udp sc=70 risk=5 ping=20 speed=30Mbps
    cipher: AES-128-CBC
    auth: SHA1
    mtu: 1100
    ping: 10
    ca: |
      CA-BODY
    cert: |
      CERT
    key: |
      KEY
  - name: VG-JP-1.2.3.4
    type: openvpn
    server: 1.2.3.4
    port: 1194
    proto: tcp
    udp: true
    # tcp sc=50 risk=10 ping=40 speed=12Mbps
    cipher: AES-128-CBC
    auth: SHA1
    mtu: 1100
    ping: 10
    ca: |
      CA-BODY
    cert: |
      CERT
    key: |
      KEY
`

func TestRenderParity(t *testing.T) {
	var doc struct {
		Nodes []json.RawMessage `json:"nodes"`
	}
	if err := json.Unmarshal([]byte(fixtureNodes), &doc); err != nil {
		t.Fatal(err)
	}
	var tpl Template
	if err := json.Unmarshal([]byte(fixtureTpl), &tpl); err != nil {
		t.Fatal(err)
	}
	got := Render(Clean(doc.Nodes), tpl, nil)
	if got != wantYAML {
		t.Fatalf("render mismatch:\n--- got ---\n%s\n--- want ---\n%s", got, wantYAML)
	}
}

func TestRenderGPNeedsConfig(t *testing.T) {
	raw := []json.RawMessage{
		[]byte(`{"ip":"9.9.9.9","p":443,"k":"g","sc":5,"r":5,"cc":"de","f":"00"}`),
		[]byte(`{"ip":"9.9.9.10","p":443,"k":"g","sc":5,"r":5,"cc":"de","f":"00"}`),
	}
	tpl := Template{Cipher: "AES-128-CBC", Auth: "SHA1"}
	if got := Render(Clean(raw), tpl, nil); strings.Contains(got, "9.9.9.9") {
		t.Fatalf("gp node without config must be dropped: %q", got)
	}
	gp := &GPCfg{CA: "GP-CA", Username: "u", Password: "p"}
	got := Render(Clean(raw), tpl, gp)
	for _, want := range []string{"proto: udp", "username: u", "password: p", "GP-CA"} {
		if !strings.Contains(got, want) {
			t.Fatalf("gp render missing %q: %s", want, got)
		}
	}
	for _, unwanted := range []string{"cert:", "key:"} {
		if strings.Contains(got, unwanted) {
			t.Fatalf("gp render must omit %q: %s", unwanted, got)
		}
	}
	if strings.Count(got, "name: VG-DE-9.9.9.9") != 1 {
		t.Fatalf("dedup across gp nodes failed:\n%s", got)
	}
}

func TestNumbersPrintLikePython(t *testing.T) {
	raw := []json.RawMessage{
		[]byte(`{"ip":"9.9.9.11","p":443,"k":"t","sc":5,"r":5,"cc":"fr","pi":9,"sp":43.0,"f":"00"}`),
		[]byte(`{"ip":"9.9.9.12","p":443,"k":"t","sc":5,"r":6,"cc":"fr","pi":1,"sp":15,"f":"00"}`),
	}
	got := Render(Clean(raw), Template{Cipher: "AES-128-CBC", Auth: "SHA1"}, nil)
	for _, want := range []string{"# tcp sc=5 risk=5 ping=9 speed=43.0Mbps", "# tcp sc=5 risk=6 ping=1 speed=15Mbps"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
}

func TestGenerateMissingSourceKeepsFile(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "hub-nodes.yaml")
	os.WriteFile(out, []byte("previous\n"), 0o644)
	var warned []string
	opt := Defaults()
	opt.Source = filepath.Join(dir, "absent.json")
	opt.Out = out
	opt.OVPN = filepath.Join(dir, "absent-tpl.json")
	opt.LogSink = func(s string) { warned = append(warned, s) }
	if err := Generate(opt); err != nil {
		t.Fatalf("missing source must exit 0: %v", err)
	}
	data, _ := os.ReadFile(out)
	if string(data) != "previous\n" {
		t.Fatalf("out clobbered: %q", data)
	}
	if len(warned) != 1 || !strings.Contains(warned[0], "WARNING") {
		t.Fatalf("warned=%v", warned)
	}
}

func TestGenerateHotReload(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "nodes.json"), []byte(fixtureNodes), 0o644)
	os.WriteFile(filepath.Join(dir, "tpl.json"), []byte(fixtureTpl), 0o644)
	out := filepath.Join(dir, "providers", "hub-nodes.yaml")
	var put bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Path == "/providers/proxies/hub" {
			put = true
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	opt := Defaults()
	opt.Source = filepath.Join(dir, "nodes.json")
	opt.OVPN = filepath.Join(dir, "tpl.json")
	opt.Out = out
	opt.API = srv.URL
	opt.LogSink = func(s string) { t.Log(s) }
	if err := Generate(opt); err != nil {
		t.Fatal(err)
	}
	if !put {
		t.Fatal("controller hot reload not issued")
	}
	data, err := os.ReadFile(out)
	if err != nil || !strings.Contains(string(data), "VG-US-1.2.3.5") {
		t.Fatalf("provider=%q err=%v", data, err)
	}
}
