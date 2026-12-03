package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestNextPortBaseOnlyWhenAbsent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.sqlite")
	db, err := Open(path, FoxySchema)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()
	p1, err := db.NextPort("public_port", 20000)
	if err != nil || p1 != 20000 {
		t.Fatalf("p1=%d err=%v", p1, err)
	}
	p2, err := db.NextPort("public_port", 99999)
	if err != nil || p2 != 20001 {
		t.Fatalf("p2=%d err=%v (base must not reset a stored counter)", p2, err)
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
