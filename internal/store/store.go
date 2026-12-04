// Package store serializes all sqlite access through one goroutine, matching
// the Python stores' single-writer invariant.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	_ "modernc.org/sqlite"
)

// DB owns one sqlite handle and runs every operation on its goroutine.
type DB struct {
	path   string
	db     *sql.DB
	req    chan request
	stop   chan struct{}
	done   chan struct{}
	once   sync.Once
	closed atomic.Bool
}

// ErrClosed is returned by Do after Close.
var ErrClosed = errors.New("store: closed")

type request struct {
	fn   func(*sql.DB) error
	resp chan error
}

// Open opens (or creates) path with a 5 s busy timeout and immediate write
// transactions, then applies the schema.
func Open(path string, schema string) (*DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	if schema != "" {
		if _, err := db.Exec(schema); err != nil {
			db.Close()
			return nil, fmt.Errorf("schema: %w", err)
		}
	}
	d := &DB{path: path, db: db, req: make(chan request), stop: make(chan struct{}), done: make(chan struct{})}
	go d.loop()
	return d, nil
}

func (d *DB) loop() {
	defer close(d.done)
	for {
		select {
		case r := <-d.req:
			r.resp <- r.fn(d.db)
		case <-d.stop:
			return
		}
	}
}

// Do runs fn on the store goroutine. A Close that wins the race returns
// ErrClosed instead of blocking the caller forever.
func (d *DB) Do(fn func(*sql.DB) error) error {
	if d == nil || d.closed.Load() {
		return ErrClosed
	}
	resp := make(chan error, 1)
	select {
	case d.req <- request{fn: fn, resp: resp}:
	case <-d.stop:
		return ErrClosed
	}
	return <-resp
}

// PortBand is how many ports one counter owns: [base, base+PortBand).
const PortBand = 1000

// NextPort returns the persisted counter for key and advances it. The base is
// used only when the key has no row, exactly like the Python stores. The counter
// stays in its band: it wraps at the end, and a stored value outside the band
// re-enters at base. Unbounded counters of two pools met on the same ports, and
// every spawn there died on "address already in use".
func (d *DB) NextPort(key string, base int) (int, error) {
	if base <= 0 || base > 65535 {
		return 0, fmt.Errorf("port base %d out of range", base)
	}
	high := base + PortBand
	if high > 65536 {
		high = 65536
	}
	var out int
	err := d.Do(func(db *sql.DB) error {
		var raw string
		err := db.QueryRow("SELECT value FROM meta WHERE key=?", key).Scan(&raw)
		next := base
		switch {
		case err == nil:
			if _, scanErr := fmt.Sscanf(raw, "%d", &next); scanErr != nil {
				return fmt.Errorf("meta %s: %w", key, scanErr)
			}
		case err != sql.ErrNoRows:
			return err
		}
		if next < base || next >= high {
			next = base
		}
		advance := next + 1
		if advance == high {
			advance = base
		}
		if _, err := db.Exec(
			"INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
			key, fmt.Sprintf("%d", advance)); err != nil {
			return err
		}
		out = next
		return nil
	})
	return out, err
}

// Close stops the goroutine and closes the handle. Safe to call twice.
func (d *DB) Close() error {
	if d == nil {
		return nil
	}
	var err error
	d.once.Do(func() {
		d.closed.Store(true)
		close(d.stop)
		<-d.done
		if d.db != nil {
			err = d.db.Close()
			d.db = nil
		}
	})
	return err
}

// Schema constants copied verbatim from the Python stores.

const FoxySchema = `
CREATE TABLE IF NOT EXISTS accounts (
    token       TEXT PRIMARY KEY,
    email       TEXT NOT NULL DEFAULT '',
    uid         TEXT NOT NULL DEFAULT '',
    quota_max   INTEGER NOT NULL DEFAULT 0,
    quota_left  INTEGER NOT NULL DEFAULT 0,
    quota_reset TEXT NOT NULL DEFAULT '',
    state       TEXT NOT NULL DEFAULT 'free',
    assigned_to TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS instances (
    uid           TEXT PRIMARY KEY,
    public_port   INTEGER NOT NULL UNIQUE,
    internal_port INTEGER NOT NULL,
    country       TEXT NOT NULL DEFAULT '',
    proxy         TEXT NOT NULL DEFAULT '',
    tokens        TEXT NOT NULL DEFAULT '[]',
    created_at    REAL NOT NULL DEFAULT 0,
    rotated_at    REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);`

const UrnSchema = `
CREATE TABLE IF NOT EXISTS accounts (
    token        TEXT PRIMARY KEY,
    network_id   TEXT NOT NULL DEFAULT '',
    network_name TEXT NOT NULL DEFAULT '',
    quota_max    INTEGER NOT NULL DEFAULT 0,
    quota_left   INTEGER NOT NULL DEFAULT 0,
    quota_reset  TEXT NOT NULL DEFAULT '',
    state        TEXT NOT NULL DEFAULT 'free',
    assigned_to  TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS instances (
    uid           TEXT PRIMARY KEY,
    public_port   INTEGER NOT NULL UNIQUE,
    internal_port INTEGER NOT NULL,
    country       TEXT NOT NULL DEFAULT '',
    proxy         TEXT NOT NULL DEFAULT '',
    tokens        TEXT NOT NULL DEFAULT '[]',
    created_at    REAL NOT NULL DEFAULT 0,
    rotated_at    REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);`

// Trim gives callers the schema without surrounding blank lines.
func Trim(s string) string { return strings.TrimSpace(s) }
