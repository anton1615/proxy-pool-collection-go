package urn

import (
	"crypto/sha1"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestSafeName(t *testing.T) {
	sum := sha1.Sum([]byte("Hello World!"))
	want := "Hello_World_-" + hex.EncodeToString(sum[:])[:8]
	if got := safeName("Hello World!"); got != want {
		t.Fatalf("safeName = %q, want %q", got, want)
	}
	if got := safeName(""); got[:7] != "client-" {
		t.Fatalf("empty uid stem: %q", got)
	}
	long := safeName("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ")
	if len(long) != 40+1+8 {
		t.Fatalf("long stem length: %q (%d)", long, len(long))
	}
}

func TestRefreshAccountsIngestAndDedup(t *testing.T) {
	opts := testOptions(t)
	pool := "# comment line\n\nseed-a\n  seed-b  \n  #not-a-comment\nseed-a\n"
	if err := os.WriteFile(opts.Pool, []byte(pool), 0o600); err != nil {
		t.Fatal(err)
	}
	// An auth record with no seedphrase and a corrupt record are skipped.
	if err := os.WriteFile(filepath.Join(opts.AuthDir, "empty.json"), []byte(`{"network_id":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(opts.AuthDir, "bad.json"), []byte(`{`), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := openStore(opts.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := newManager(opts, st)
	added, err := m.refreshAccounts()
	if err != nil {
		t.Fatal(err)
	}
	// seed-a (deduped), seed-b, and "  #not-a-comment" -> "#not-a-comment":
	// the live file checks the comment marker before stripping.
	if added != 3 {
		t.Fatalf("added = %d, want 3", added)
	}
	again, err := m.refreshAccounts()
	if err != nil {
		t.Fatal(err)
	}
	if again != 0 {
		t.Fatalf("second refresh added %d", again)
	}
	accounts, err := st.accounts()
	if err != nil {
		t.Fatal(err)
	}
	byToken := map[string]Account{}
	for _, a := range accounts {
		byToken[a.Token] = a
	}
	if len(byToken) != 3 {
		t.Fatalf("accounts = %d: %+v", len(byToken), byToken)
	}
	if a := byToken["seed-a"]; a.NetworkID != "net-0" || a.NetworkName != "account-0" {
		t.Fatalf("metadata not applied: %+v", a)
	}
	if a := byToken["seed-b"]; a.NetworkID != "net-1" {
		t.Fatalf("trimmed seed metadata: %+v", a)
	}
	if _, ok := byToken["#not-a-comment"]; !ok {
		t.Fatalf("indented comment became a token in live code: %+v", byToken)
	}
}

func TestRefreshKeepsExistingQuotaAndState(t *testing.T) {
	opts := testOptions(t)
	st, err := openStore(opts.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := newManager(opts, st)
	if _, err := m.refreshAccounts(); err != nil {
		t.Fatal(err)
	}
	if err := st.setAccountState("seed-a", "assigned", "node"); err != nil {
		t.Fatal(err)
	}
	if err := st.setAccountQuota("seed-a", 100, 42, "later"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.refreshAccounts(); err != nil {
		t.Fatal(err)
	}
	accounts, err := st.accounts()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range accounts {
		if a.Token != "seed-a" {
			continue
		}
		if a.State != "assigned" || a.AssignedTo != "node" || a.QuotaLeft != 42 || a.QuotaMax != 100 {
			t.Fatalf("upsert clobbered quota/state: %+v", a)
		}
	}
}
