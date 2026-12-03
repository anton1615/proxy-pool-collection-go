// Package eventlog appends one JSON object per line and rotates at 5 MiB.
package eventlog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Log is a single-writer append log. A broken sink disables itself instead of
// failing the caller.
type Log struct {
	path     string
	maxBytes int64
	mu       sync.Mutex
	f        *os.File
	disabled bool
}

// Open opens or creates the log, mode 0600.
func Open(path string) (*Log, error) { return OpenLimit(path, 5*1024*1024) }

// OpenLimit is Open with an explicit rotation threshold.
func OpenLimit(path string, maxBytes int64) (*Log, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &Log{path: path, maxBytes: maxBytes, f: f}, nil
}

// Emit writes {ts, ev, ...fields}. One Write call per line keeps readers from
// seeing interleaved records.
func (l *Log) Emit(ev string, fields map[string]any) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.disabled || l.f == nil {
		return
	}
	rec := make(map[string]any, len(fields)+2)
	for k, v := range fields {
		rec[k] = v
	}
	rec["ts"] = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	rec["ev"] = ev
	buf, err := json.Marshal(rec)
	if err != nil {
		return
	}
	buf = append(buf, '\n')
	if _, err := l.f.Write(buf); err != nil {
		l.disabled = true
		return
	}
	l.rotateIfBig()
}

func (l *Log) rotateIfBig() {
	st, err := l.f.Stat()
	if err != nil || st.Size() < l.maxBytes {
		return
	}
	l.f.Close()
	l.f = nil
	_ = os.Rename(l.path, l.path+".1")
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		l.disabled = true
		return
	}
	l.f = f
}

// Close closes the underlying file.
func (l *Log) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	l.disabled = true
	return err
}
