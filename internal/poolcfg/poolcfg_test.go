package poolcfg

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, body string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pools.json")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PPC_POOLS_CONFIG", path)
}

func TestLazyStart(t *testing.T) {
	t.Setenv("PPC_POOLS_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	if on, err := LazyStart("ws"); err != nil || !on {
		t.Fatalf("missing file: on=%v err=%v, want true nil", on, err)
	}
	write(t, `{"lazy_start": {"ws": false}}`)
	for pool, want := range map[string]bool{"foxy": true, "urn": true, "ws": false, "adguard": true} {
		if on, err := LazyStart(pool); err != nil || on != want {
			t.Errorf("%s: on=%v err=%v, want %v nil", pool, on, err, want)
		}
	}
}

func TestLazyStartRejectsBadConfig(t *testing.T) {
	for name, body := range map[string]string{
		"broken json":   `{"lazy_start": {`,
		"not an object": `{"lazy_start": false}`,
		"not a bool":    `{"lazy_start": {"ws": "false"}}`,
		"a number":      `{"lazy_start": {"ws": 0}}`,
		"unknown pool":  `{"lazy_start": {"vg": false}}`,
	} {
		write(t, body)
		if _, err := LazyStart("ws"); err == nil {
			t.Errorf("%s: LazyStart succeeded, want an error", name)
		}
	}
}
