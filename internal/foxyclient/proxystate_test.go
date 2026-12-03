package foxyclient

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sampleCountries() []country {
	return []country{
		{Name: "Recommended", Code: "REC", Cities: []city{{Name: "Auto", Code: "AUTO", Servers: []server{
			{Hostname: "rec.example", Port: 443, Protocols: []protocol{{Name: "connect", Host: "rec.example", Port: 8443}}},
		}}}},
		{Name: "Japan", Code: "JP", Cities: []city{{Name: "Tokyo", Code: "TYO", Servers: []server{
			{Hostname: "jp1.example", Port: 443},
			{Hostname: "quarantined.example", Port: 443, Quarantined: true},
		}}}},
		{Name: "United States", Code: "US", Cities: []city{{Name: "New York", Code: "NYC", Servers: []server{
			{Hostname: "us1.example", Port: 443},
		}}}},
	}
}

func TestResolveProxyExplicitWins(t *testing.T) {
	c, fromState, err := resolveProxy(sampleCountries(), "1.2.3.4:8080", "JP", nil)
	if err != nil {
		t.Fatal(err)
	}
	if fromState || c.Host != "1.2.3.4" || c.Port != 8080 {
		t.Fatalf("candidate = %+v fromState=%v", c, fromState)
	}
	if _, _, err := resolveProxy(nil, "bad", "", nil); err == nil {
		t.Fatal("expected parse error")
	}
}

func TestResolveProxyDefaultsToRECAndSkipsQuarantine(t *testing.T) {
	c, _, err := resolveProxy(sampleCountries(), "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Host != "rec.example" || c.Port != 8443 {
		t.Fatalf("REC candidate = %+v", c)
	}
	for range 40 {
		c, _, err := resolveProxy(sampleCountries(), "", "JP", nil)
		if err != nil {
			t.Fatal(err)
		}
		if c.Host == "quarantined.example" {
			t.Fatal("quarantined server selected")
		}
	}
	if _, _, err := resolveProxy(sampleCountries(), "", "ZZ", nil); err == nil || !strings.Contains(err.Error(), "no available servers") {
		t.Fatalf("unknown country error = %v", err)
	}
}

func TestProxyStateReuseAndFailureClearing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "proxy.json")
	store := &proxyStateStore{path: path}
	if _, _, err := resolveProxy(sampleCountries(), "", "JP", store); err != nil {
		t.Fatal(err)
	}
	c, fromState, err := resolveProxy(sampleCountries(), "", "", store)
	if err != nil {
		t.Fatal(err)
	}
	if !fromState || c.CountryCode != "JP" {
		t.Fatalf("state not reused: %+v fromState=%v", c, fromState)
	}
	for i := 1; i <= 2; i++ {
		failures, cleared := store.recordFailure()
		if cleared || failures != i {
			t.Fatalf("failure %d: failures=%d cleared=%v", i, failures, cleared)
		}
	}
	failures, cleared := store.recordFailure()
	if !cleared || failures != 3 {
		t.Fatalf("third failure: failures=%d cleared=%v", failures, cleared)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("state file should be removed, stat err = %v", err)
	}
}

func TestDetectClaimTimeOffset(t *testing.T) {
	now := time.Now()
	fresh := proxyPassClaims{Nbf: now.Add(-time.Minute).Unix(), Exp: now.Add(time.Hour).Unix()}
	if off := detectClaimTimeOffset(fresh, now); off != 0 {
		t.Fatalf("fresh claims offset = %v", off)
	}
	shifted := proxyPassClaims{Nbf: now.Add(5*time.Hour - time.Minute).Unix(), Exp: now.Add(6 * time.Hour).Unix()}
	off := detectClaimTimeOffset(shifted, now)
	if off >= 0 {
		t.Fatalf("shifted claims offset = %v, want a negative shift", off)
	}
	start := time.Unix(shifted.Nbf, 0).Add(off)
	exp := time.Unix(shifted.Exp, 0).Add(off)
	if !within(start.Add(-proxyPassClaimTimeTolerance), exp.Add(proxyPassClaimTimeTolerance), now) {
		t.Fatalf("offset %v does not make the window plausible", off)
	}
}
