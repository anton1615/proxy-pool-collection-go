package urn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseArgsLiveFlagsAndEnv(t *testing.T) {
	t.Setenv("KILL_REQ_GRACE", "12.5")
	t.Setenv("KILL_RESP_GRACE", "2")
	opts, err := ParseArgs([]string{
		"--bind-host", "127.0.0.1",
		"--api-port", "18090",
		"--api-bind-host", "127.0.0.2",
		"--ui-token", "urn-dashboard",
		"--profile", "roar",
		"--poll-interval", "12.5",
		"--bind-wait", "3",
		"--public-port-base", "41000",
		"--internal-port-base", "51000",
		"--pool", "/state/pool.txt",
		"--auth-dir", "/state/auth",
		"--db", "/state/db.sqlite",
		"--log-dir", "/state/logs",
		"--urnproxy", "/opt/urnproxy",
		"--api-url", "http://127.0.0.1:1/",
	})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if opts.Profile != ProfileRoar || opts.APIPort != 18090 || opts.APIBindHost != "127.0.0.2" {
		t.Fatalf("unexpected options: %+v", opts)
	}
	if opts.PublicPortBase != 41000 || opts.InternalPortBase != 51000 {
		t.Fatalf("port bases: %+v", opts)
	}
	if opts.KillReqGrace != 12.5 || opts.KillRespGrace != 2 {
		t.Fatalf("env graces: %+v", opts)
	}
	if opts.BindWait != 3 || opts.PollInterval != 12.5 {
		t.Fatalf("float seconds flags: %+v", opts)
	}
	if opts.APIURL != "http://127.0.0.1:1" {
		t.Fatalf("api url not trimmed: %q", opts.APIURL)
	}
}

func TestUITokenValidation(t *testing.T) {
	tooLong := strings.Repeat("a", 65)
	cases := []struct {
		name    string
		token   string
		profile Profile
		wantErr bool
	}{
		{"empty main", "", ProfileMain, false},
		{"simple", "urn-dashboard", ProfileMain, false},
		{"slash", "a/b", ProfileMain, true},
		{"too long", tooLong, ProfileMain, true},
		{"reserved status", "status", ProfileMain, true},
		{"cooldown main reserved", "cooldown", ProfileMain, true},
		{"cooldown roam usable", "cooldown", ProfileRoar, false},
		{"ui-state main reserved", "ui-state", ProfileMain, true},
		{"ui-state roar usable", "ui-state", ProfileRoar, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := DefaultOptions()
			opts.Profile = tc.profile
			opts.UIToken = tc.token
			err := opts.Validate()
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %q", tc.token)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.wantErr && err != nil && err.Error() != "--ui-token must be 1-64 chars of [A-Za-z0-9_-] and not an API path name" {
				t.Fatalf("error text: %q", err.Error())
			}
		})
	}
}

func TestUnknownProfileAndFlag(t *testing.T) {
	if _, err := ParseArgs([]string{"--profile", "wat"}); err == nil {
		t.Fatal("expected unknown profile error")
	}
	if _, err := ParseArgs([]string{"--nope"}); err == nil {
		t.Fatal("expected unknown flag error")
	}
}

func TestResolveDefaultsHubFilesNextToDB(t *testing.T) {
	dir := t.TempDir()
	opts := DefaultOptions()
	opts.Dir = dir
	opts.DB = "state/db.sqlite"
	opts.Pool = "pool.txt"
	if err := opts.Resolve(); err != nil {
		t.Fatal(err)
	}
	if opts.Pool != filepath.Join(dir, "pool.txt") {
		t.Fatalf("pool: %s", opts.Pool)
	}
	if opts.DB != filepath.Join(dir, "state/db.sqlite") {
		t.Fatalf("db: %s", opts.DB)
	}
	if opts.HubOpen != filepath.Join(dir, "state/hub-open.json") {
		t.Fatalf("hub-open: %s", opts.HubOpen)
	}
	if opts.HubDB != filepath.Join(dir, "state/hub.sqlite") {
		t.Fatalf("hub-db: %s", opts.HubDB)
	}
}

func TestResolveExpandsTildeInAdapterPath(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Skip("no home directory")
	}
	opts := DefaultOptions()
	opts.Dir = t.TempDir()
	opts.UrnProxy = "~/bin/urnproxy"
	if err := opts.Resolve(); err != nil {
		t.Fatal(err)
	}
	if opts.UrnProxy != filepath.Join(home, "bin/urnproxy") {
		t.Fatalf("adapter: %s", opts.UrnProxy)
	}
}
