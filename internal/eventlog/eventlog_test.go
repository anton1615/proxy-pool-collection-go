package eventlog

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmitAndRotate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	l, err := OpenLimit(path, 400)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for i := 0; i < 6; i++ {
		l.Emit("front", map[string]any{"uid": "u", "fail": map[string]int{"client_gone": i}})
	}
	l.Close()
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("rotated file missing: %v", err)
	}
	var last map[string]any
	count := 0
	for _, name := range []string{path + ".1", path} {
		f, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var rec map[string]any
			if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
				t.Fatalf("bad line %q: %v", sc.Text(), err)
			}
			last = rec
			count++
		}
		f.Close()
	}
	if count < 6 || last == nil {
		t.Fatal("no records after rotation")
	}
	if last["ev"] != "front" || last["uid"] != "u" {
		t.Fatalf("record = %v", last)
	}
	ts, _ := last["ts"].(string)
	if !strings.HasSuffix(ts, "Z") || len(ts) != 20 {
		t.Fatalf("ts = %q", ts)
	}
}
