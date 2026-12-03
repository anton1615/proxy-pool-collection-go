package jsonfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteAtomicIndentAndMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "register.json")
	v := map[string]any{"b": map[string]any{"port": 7911}, "a": "x<y"}
	if err := WriteAtomic(path, v, Options{Indent: 1, SortKeys: true}); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	want := "{\n \"a\": \"x<y\",\n \"b\": {\n  \"port\": 7911\n }\n}"
	if string(got) != want {
		t.Fatalf("got %q want %q", got, want)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o want 600", st.Mode().Perm())
	}
}
