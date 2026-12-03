package urn

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestEmbeddedUI(t *testing.T) {
	if !strings.HasPrefix(uiHTML, "<!doctype html>") {
		t.Fatalf("ui starts: %q", uiHTML[:20])
	}
	if !strings.HasSuffix(uiHTML, "</html>\n") {
		t.Fatalf("ui tail: %q", uiHTML[len(uiHTML)-20:])
	}
	if runes := utf8.RuneCountInString(uiHTML); runes != 10646 {
		t.Fatalf("ui runes = %d; extraction changed", runes)
	}
	for _, needle := range []string{"urn 節點", `api("ui-state")`, `api("rotate", {uid: i.uid})`, "setInterval"} {
		if !strings.Contains(uiHTML, needle) {
			t.Fatalf("ui missing %q", needle)
		}
	}
}

func TestRingBoundKeepsNewest(t *testing.T) {
	r := newRing(3)
	for _, v := range []string{"a", "b", "c", "d", "e"} {
		r.add(v)
	}
	if len(r.items) != 3 || r.items[0] != "c" || r.items[1] != "d" || r.items[2] != "e" {
		t.Fatalf("ring: %v", r.items)
	}
	if r.contains("b") || !r.contains("e") {
		t.Fatalf("ring membership: %v", r.items)
	}
}

func TestReadinessTimeouts(t *testing.T) {
	if readyTimeout() != 15*time.Second {
		t.Fatalf("ready timeout = %v", readyTimeout())
	}
	if burstTimeout() != 45*time.Second {
		t.Fatalf("burst timeout = %v", burstTimeout())
	}
	if time.Duration(DefaultDrainTimeout*float64(time.Second)) != 120*time.Second {
		t.Fatalf("drain timeout = %v", DefaultDrainTimeout)
	}
}

func TestTwoRegistersGetDistinctPortsAndCounters(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	m := newTestManager(t, opts)
	srv := startAPI(t, m)
	for _, uid := range []string{"first", "second"} {
		if code, body, _ := httpGet(t, srv.URL+"/register?uid="+uid); code != 200 {
			t.Fatalf("register %s = %d %q", uid, code, body)
		}
	}
	insts, err := m.st.instances()
	if err != nil {
		t.Fatal(err)
	}
	if len(insts) != 2 {
		t.Fatalf("instances: %+v", insts)
	}
	if insts[0].PublicPort == insts[1].PublicPort || insts[0].InternalPort == insts[1].InternalPort {
		t.Fatalf("ports collided: %+v", insts)
	}
	if insts[0].PublicPort != opts.PublicPortBase || insts[1].PublicPort != opts.PublicPortBase+1 {
		t.Fatalf("public counter: %d %d base %d", insts[0].PublicPort, insts[1].PublicPort, opts.PublicPortBase)
	}
	if insts[0].InternalPort != opts.InternalPortBase || insts[1].InternalPort != opts.InternalPortBase+1 {
		t.Fatalf("internal counter: %d %d base %d", insts[0].InternalPort, insts[1].InternalPort, opts.InternalPortBase)
	}
	if insts[0].UID+"-"+insts[1].UID != "first-second" && insts[0].UID+"-"+insts[1].UID != "second-first" {
		t.Fatalf("uids: %s %s", insts[0].UID, insts[1].UID)
	}
}

func TestManagerReusesPersistedJWT(t *testing.T) {
	stub, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	first := newTestManager(t, opts)
	if jwt := first.cachedJWT("seed-a"); jwt != "jwt-seed-a" {
		t.Fatalf("first login = %q", jwt)
	}
	// A fresh manager has an empty in-memory cache; the meta row must carry
	// the login so a restart does not burn the address-level login quota.
	second := newTestManager(t, opts)
	if jwt := second.cachedJWT("seed-a"); jwt != "jwt-seed-a" {
		t.Fatalf("reused login = %q", jwt)
	}
	stub.mu.Lock()
	calls := stub.loginCalls
	stub.mu.Unlock()
	if calls != 1 {
		t.Fatalf("login calls = %d, want 1", calls)
	}
}
