package urn

import (
	"testing"
)

func providerMaps(entries ...map[string]any) []map[string]any { return entries }

func TestPickProviderMainTierAndExitDedup(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	m := newTestManager(t, opts)
	now := m.nowFloat()
	writeHubOpen(t, opts, now, providerMaps(
		map[string]any{"id": "a", "ip": "203.0.113.1", "sp": 100.0, "fail": 0, "sp_ts": now},
		map[string]any{"id": "b", "ip": "203.0.113.1", "sp": 90.0, "fail": 0, "sp_ts": now},
		map[string]any{"id": "c", "ip": "203.0.113.2", "sp": nil, "fail": 0},
		map[string]any{"id": "d", "ip": "203.0.113.3", "sp": 100.0, "fail": 1},
		map[string]any{"id": "e", "ip": "203.0.113.4", "sp": 50.0, "fail": 0, "sp_ts": now},
	))
	counts := map[string]int{}
	for range 200 {
		id, warning, err := m.pickProvider("", "")
		if err != nil {
			t.Fatal(err)
		}
		if warning != "" {
			t.Fatalf("unexpected warning: %q", warning)
		}
		counts[id]++
	}
	if counts["c"] != 0 || counts["d"] != 0 {
		t.Fatalf("weight-0 tier served: %+v", counts)
	}
	for _, id := range []string{"a", "b", "e"} {
		if counts[id] == 0 {
			t.Fatalf("tier-1 provider %s never picked: %+v", id, counts)
		}
	}
	m.recentMu.Lock()
	picks := append([]string(nil), m.recentPicks.items...)
	ips := append([]string(nil), m.recentIPs.items...)
	m.recentMu.Unlock()
	if len(picks) == 0 || len(ips) == 0 {
		t.Fatalf("recent memory empty: picks=%v ips=%v", picks, ips)
	}
}

func TestFreshGroupsDropsRememberedProvidersAndIPs(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	m := newTestManager(t, opts)
	m.recentMu.Lock()
	m.recentPicks.add("a")
	m.recentIPs.add("ip2")
	groups := m.freshGroups([]provider{
		{ID: "a", IP: "ip1"},
		{ID: "b", IP: "ip1"},
		{ID: "c", IP: "ip2"},
		{ID: "d", IP: "ip3"},
	})
	m.recentMu.Unlock()
	got := map[string][]string{}
	for _, g := range groups {
		for _, p := range g.items {
			got[g.key] = append(got[g.key], p.ID)
		}
	}
	if len(got["ip1"]) != 1 || got["ip1"][0] != "b" {
		t.Fatalf("ip1 group: %+v", got)
	}
	if _, ok := got["ip2"]; ok {
		t.Fatalf("remembered exit IP served: %+v", got)
	}
	if len(got["ip3"]) != 1 || got["ip3"][0] != "d" {
		t.Fatalf("ip3 group: %+v", got)
	}
}

func TestPickProviderFallsBackToRestOnly(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	m := newTestManager(t, opts)
	writeHubOpen(t, opts, m.nowFloat(), providerMaps(
		map[string]any{"id": "c", "ip": "203.0.113.2", "sp": nil, "fail": 0},
		map[string]any{"id": "d", "ip": "203.0.113.3", "sp": 10.0, "fail": 1},
	))
	seen := map[string]bool{}
	for range 20 {
		id, _, err := m.pickProvider("", "")
		if err != nil {
			t.Fatal(err)
		}
		seen[id] = true
	}
	if !seen["c"] || !seen["d"] {
		t.Fatalf("rest tier not served: %+v", seen)
	}
}

func TestPickProviderStaleHubUsesAPI(t *testing.T) {
	stub, api := newStubAPI(t)
	stub.mu.Lock()
	stub.locations = []map[string]any{{
		"location_id": "loc-us", "name": "United States", "country_code": "US",
		"location_type": "country", "provider_count": 5,
	}}
	stub.providers = []map[string]any{
		{"client_id": "api-1", "tier": 1, "estimated_bytes_per_second": 100,
			"location": map[string]string{"city": "A", "region": "B"}},
		{"client_id": "api-2", "tier": 2, "estimated_bytes_per_second": 50,
			"location": map[string]string{"city": "C", "region": "D"}},
	}
	stub.mu.Unlock()
	opts := testOptions(t)
	opts.APIURL = api.URL
	m := newTestManager(t, opts)
	writeHubOpen(t, opts, m.nowFloat()-4000, providerMaps(
		map[string]any{"id": "stale", "ip": "203.0.113.9", "sp": 10.0, "fail": 0},
	))
	id, _, err := m.pickProvider("", "")
	if err != nil {
		t.Fatal(err)
	}
	if id != "api-1" && id != "api-2" {
		t.Fatalf("fallback picked %q", id)
	}
	stub.mu.Lock()
	calls := stub.providerCalls
	stub.mu.Unlock()
	if calls == 0 {
		t.Fatal("fallback never enumerated providers")
	}
	// A fresh hub file must win over the API path.
	writeHubOpen(t, opts, m.nowFloat(), providerMaps(
		map[string]any{"id": "fresh", "ip": "203.0.113.8", "sp": 10.0, "fail": 0},
	))
	if id, _, err := m.pickProvider("", ""); err != nil || id != "fresh" {
		t.Fatalf("fresh hub pick = %q, %v", id, err)
	}
}

func TestPickProviderCooldownFilterAndWarning(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	m := newTestManager(t, opts)
	now := m.nowFloat()
	writeHubOpen(t, opts, now, providerMaps(
		map[string]any{"id": "a", "ip": "203.0.113.1", "sp": 10.0, "fail": 0},
		map[string]any{"id": "b", "ip": "203.0.113.2", "sp": 10.0, "fail": 0},
	))
	target := "203.0.113.1"
	if err := m.st.putCooldown("uid1", target, &target, nil, now+100, now); err != nil {
		t.Fatal(err)
	}
	for range 20 {
		id, warning, err := m.pickProvider("uid1", "")
		if err != nil {
			t.Fatal(err)
		}
		if id != "b" {
			t.Fatalf("cooldown target served: %q (warning %q)", id, warning)
		}
	}
	second := "203.0.113.2"
	if err := m.st.putCooldown("uid1", second, &second, nil, now+100, now); err != nil {
		t.Fatal(err)
	}
	id, warning, err := m.pickProvider("uid1", "")
	if err != nil {
		t.Fatal(err)
	}
	if id == "" || warning != "cooldown_ignored" {
		t.Fatalf("all-cooled pick = %q warning %q", id, warning)
	}
}

func TestPickProviderGlobalScopeAddsHubRows(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	m := newTestManager(t, opts)
	db := openRaw(t, opts.HubDB)
	if _, err := db.Exec(`CREATE TABLE providers (
		client_id TEXT, exit_ip TEXT, sp_ewma REAL, sp_fail INTEGER, last_seen REAL)`); err != nil {
		t.Fatal(err)
	}
	now := m.nowFloat()
	if _, err := db.Exec(`INSERT INTO providers VALUES
		('hub-1','198.51.100.1',50.0,0,?),
		('hub-old','198.51.100.2',50.0,0,?),
		('hub-dead','198.51.100.3',50.0,5,?)`, now, now-49*3600, now); err != nil {
		t.Fatal(err)
	}
	writeHubOpen(t, opts, now, providerMaps(
		map[string]any{"id": "a", "ip": "203.0.113.1", "sp": 10.0, "fail": 0},
	))
	seen := map[string]bool{}
	for range 150 {
		id, _, err := m.pickProvider("", "global")
		if err != nil {
			t.Fatal(err)
		}
		seen[id] = true
	}
	if !seen["hub-1"] || !seen["a"] {
		t.Fatalf("global scope missing hub rows: %+v", seen)
	}
	if seen["hub-old"] || seen["hub-dead"] {
		t.Fatalf("global scope served out-of-window or failed rows: %+v", seen)
	}
}

func TestPickProviderRoarTiers(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	opts.Profile = ProfileRoar
	m := newTestManager(t, opts)
	now := m.nowFloat()
	writeHubOpen(t, opts, now, providerMaps(
		map[string]any{"id": "fresh", "ip": "203.0.113.1", "sp": 10.0, "sp_ts": now, "fail": 0},
		map[string]any{"id": "stale", "ip": "203.0.113.2", "sp": 10.0, "sp_ts": now - 25*3600, "fail": 0},
		map[string]any{"id": "unmeasured", "ip": "203.0.113.3", "sp": nil, "fail": 0},
		map[string]any{"id": "failed", "ip": "203.0.113.4", "sp": 10.0, "sp_ts": now, "fail": 2},
	))
	counts := map[string]int{}
	for range 800 {
		id, _, err := m.pickProvider("", "")
		if err != nil {
			t.Fatal(err)
		}
		counts[id]++
	}
	if counts["fresh"] <= counts["stale"] {
		t.Fatalf("fresh tier should dominate: %+v", counts)
	}
	if counts["stale"] <= counts["unmeasured"] {
		t.Fatalf("scored tier should beat unmeasured: %+v", counts)
	}
	if counts["unmeasured"] == 0 || counts["failed"] == 0 {
		t.Fatalf("roar rest tier must remain reachable: %+v", counts)
	}
}

func TestLocationAndProviderListShapes(t *testing.T) {
	stub, api := newStubAPI(t)
	stub.mu.Lock()
	stub.locations = []map[string]any{
		{"location_id": "loc-us", "name": "United States", "country_code": "US",
			"location_type": "country", "provider_count": 2},
		{"location_id": "loc-city", "name": "Some City", "country_code": "US",
			"location_type": "city", "provider_count": 9},
		{"location_id": "loc-empty", "name": "Empty", "country_code": "XX",
			"location_type": "country", "provider_count": 0},
	}
	stub.providers = []map[string]any{
		{"client_id": "p1", "tier": 1.9, "estimated_bytes_per_second": 10.7,
			"location": map[string]string{"city": "Town", "region": "State"}},
		{"client_id": "p2", "tier": 2, "estimated_bytes_per_second": 20,
			"location": map[string]string{"city": "City", "region": "Region"}},
	}
	stub.mu.Unlock()
	opts := testOptions(t)
	opts.APIURL = api.URL
	m := newTestManager(t, opts)

	locations, err := m.locationList(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(locations) != 1 || locations[0].Name != "United States" || locations[0].Providers != 2 {
		t.Fatalf("locations: %+v", locations)
	}
	if locations[0].CountryCode != "US" || locations[0].Type != "country" {
		t.Fatalf("location fields: %+v", locations[0])
	}
	providers, err := m.providerList(t.Context(), "US", 600, 600)
	if err != nil {
		t.Fatal(err)
	}
	if len(providers) != 2 || providers[0].ID != "p1" || providers[0].Tier != 1 ||
		providers[0].BPS != 10 || providers[0].City != "Town" || providers[0].Region != "State" {
		t.Fatalf("providers: %+v", providers)
	}
	// limit=0 warms incrementally: the second page is empty and the cached
	// list is kept.
	all, err := m.providerList(t.Context(), "United States", 0, 600)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("limit=0 paging: %+v", all)
	}
	if _, err := m.providerList(t.Context(), "ZZ", 10, 600); err != nil {
		t.Fatal(err)
	}
}
