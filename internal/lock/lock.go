// Package lock provides a single-owner advisory lock for a pool state dir.
package lock

import (
	"fmt"
	"os"
	"path/filepath"

	"syscall"
)

// Lock is an exclusive, non-blocking flock on a file.
type Lock struct {
	path string
	f    *os.File
}

// Acquire takes the lock or returns an error. A second caller fails fast so
// two roles (or a Go and a Python owner) never serve the same state.
func Acquire(path string) (*Lock, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("locked by another process: %s: %w", path, err)
	}
	return &Lock{path: path, f: f}, nil
}

// Close releases the lock.
func (l *Lock) Close() error {
	if l == nil || l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}
