package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestNextPortStaysInBand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.sqlite")
	db, err := Open(path, FoxySchema)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()
	// No row: the base starts the counter.
	p1, err := db.NextPort("public_port", 20000)
	if err != nil || p1 != 20000 {
		t.Fatalf("p1=%d err=%v", p1, err)
	}
	// A stored value inside the band continues where it was.
	p2, err := db.NextPort("public_port", 20000)
	if err != nil || p2 != 20001 {
		t.Fatalf("p2=%d err=%v", p2, err)
	}
	setPort := func(key, value string) {
		t.Helper()
		if err := db.Do(func(conn *sql.DB) error {
			_, err := conn.Exec(
				"INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
				key, value)
			return err
		}); err != nil {
			t.Fatalf("set %s=%s: %v", key, value, err)
		}
	}
	// A counter that walked out of the band, as the live ones did, re-enters at base.
	setPort("internal_port", "59397")
	if p, err := db.NextPort("internal_port", 30000); err != nil || p != 30000 {
		t.Fatalf("out-of-band p=%d err=%v", p, err)
	}
	// The band wraps instead of running off the port range.
	setPort("internal_port", "30999")
	if p, err := db.NextPort("internal_port", 30000); err != nil || p != 30999 {
		t.Fatalf("last p=%d err=%v", p, err)
	}
	if p, err := db.NextPort("internal_port", 30000); err != nil || p != 30000 {
		t.Fatalf("wrapped p=%d err=%v", p, err)
	}
	if _, err := db.NextPort("public_port", 99999); err == nil {
		t.Fatal("base 99999: want an error")
	}
	if err := db.Do(func(conn *sql.DB) error {
		_, err := conn.Exec(
			"INSERT INTO instances(uid,public_port,internal_port,country,proxy,tokens,created_at,rotated_at) VALUES(?,?,?,?,?,?,?,?)",
			"u1", 20000, 30000, "jp", "", `["t"]`, 1.5, 2.5)
		return err
	}); err != nil {
		t.Fatalf("insert: %v", err)
	}
	var uid string
	if err := db.Do(func(conn *sql.DB) error {
		return conn.QueryRow("SELECT uid FROM instances WHERE public_port=?", 20000).Scan(&uid)
	}); err != nil || uid != "u1" {
		t.Fatalf("uid=%q err=%v", uid, err)
	}
}

func TestUrnSchemaHasNetworkColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.sqlite")
	db, err := Open(path, UrnSchema)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()
	if err := db.Do(func(conn *sql.DB) error {
		_, err := conn.Exec("INSERT INTO accounts(token,network_id,network_name) VALUES('s','n1','N')")
		return err
	}); err != nil {
		t.Fatalf("insert urn account: %v", err)
	}
}

func TestDoAfterCloseReturnsClosed(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "db.sqlite"), FoxySchema)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if err := db.Do(func(*sql.DB) error { return nil }); err != ErrClosed {
		t.Fatalf("Do after close = %v, want ErrClosed", err)
	}
}
