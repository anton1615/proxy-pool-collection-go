package vgspeed

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultsMatchLive(t *testing.T) {
	cfg := Defaults()
	if cfg.DBPath != "/var/lib/vpngate-hub/hub.sqlite" {
		t.Errorf("DBPath=%q", cfg.DBPath)
	}
	if cfg.BasePort != 21000 {
		t.Errorf("BasePort=%d, live default is 21000", cfg.BasePort)
	}
	if cfg.Batch != 48 || cfg.Parallel != 16 || cfg.Samples != 3 {
		t.Errorf("batch defaults: %+v", cfg)
	}
	if cfg.PeerURL != "https://vpngate.whoamibb.eu.cc/api/peer" {
		t.Errorf("PeerURL=%q", cfg.PeerURL)
	}
	if cfg.NodeMaxSecs != 20 || cfg.FailCooldownN != 5 {
		t.Errorf("measurement defaults: %+v", cfg)
	}
}

func TestLoadEnvBaseDerivesPathsAndSpecificOverrides(t *testing.T) {
	env := map[string]string{
		"SPEED_BASE":       "/srv/base",
		"SPEED_DB":         "/srv/other.sqlite",
		"SPEED_BATCH":      "7",
		"SPEED_SAMPLES":    "2",
		"SPEED_ONLY_HOSTS": " a.example , b.example ,, ",
		"SPEED_ONESHOT":    "1",
		"SPEED_NO_QUALITY": "1",
		"SPEED_U_ALPHA":    "0.5",
	}
	cfg := LoadEnv(Defaults(), func(k string) string { return env[k] })
	if cfg.Base != "/srv/base" {
		t.Errorf("Base=%q", cfg.Base)
	}
	if cfg.DBPath != "/srv/other.sqlite" {
		t.Errorf("DBPath=%q", cfg.DBPath)
	}
	if cfg.WorkDir != "/srv/base/speedwork" || cfg.Alive != "/srv/base/publish/alive-nodes.json" {
		t.Errorf("derived paths: %+v", cfg)
	}
	if cfg.Batch != 7 || cfg.Samples != 2 || cfg.UAlpha != 0.5 {
		t.Errorf("ints: %+v", cfg)
	}
	if len(cfg.OnlyHosts) != 2 || cfg.OnlyHosts[0] != "a.example" || cfg.OnlyHosts[1] != "b.example" {
		t.Errorf("OnlyHosts=%v", cfg.OnlyHosts)
	}
	if !cfg.OneShot || !cfg.SkipQuality {
		t.Errorf("bools: %+v", cfg)
	}
}

func TestLoadEnvIgnoresBadNumbers(t *testing.T) {
	cfg := LoadEnv(Defaults(), func(k string) string {
		if k == "SPEED_BATCH" {
			return "not-a-number"
		}
		return ""
	})
	if cfg.Batch != 48 {
		t.Errorf("Batch=%d, want default", cfg.Batch)
	}
}

func TestLoadEnvFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "speed.env")
	body := "# comment\nSPEED_BATCH=12\nQUOTED=\"v\"\nEMPTY=\nnot a pair\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got := LoadEnvFile(path)
	if got["SPEED_BATCH"] != "12" || got["QUOTED"] != "v" || got["EMPTY"] != "" {
		t.Fatalf("parsed %v", got)
	}
	if _, ok := got["not a pair"]; ok {
		t.Fatal("line without = must be ignored")
	}
	if LoadEnvFile(filepath.Join(dir, "missing")) != nil {
		t.Fatal("missing file must return nil")
	}
}
