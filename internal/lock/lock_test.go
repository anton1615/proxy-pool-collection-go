package lock

import (
	"path/filepath"
	"testing"
)

func TestSecondAcquireFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "foxy.lock")
	first, err := Acquire(path)
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	if _, err := Acquire(path); err == nil {
		t.Fatal("second acquire succeeded; want failure")
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	again, err := Acquire(path)
	if err != nil {
		t.Fatalf("reacquire after close: %v", err)
	}
	again.Close()
}
