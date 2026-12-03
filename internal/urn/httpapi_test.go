package urn

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func httpNoRedirect(t *testing.T, method, url string) (int, string, http.Header) {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body), resp.Header
}

func TestRouteMatrixErrorsAndExactBodies(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	m := newTestManager(t, opts)
	srv := startAPI(t, m)
	base := srv.URL

	cases := []struct {
		path string
		code int
		body string
	}{
		{"/register", 400, "uid is required\n"},
		{"/delete", 400, "uid is required\n"},
		{"/country", 400, "uid is required\n"},
		{"/rotate", 400, "uid is required\n"},
		{"/rotate?uid=ghost", 404, "no such client\n"},
		{"/country?uid=ghost", 404, "no such client\n"},
		{"/nope", 404, "not found\n"},
		{"/providers?limit=abc", 500, "invalid literal for int() with base 10: 'abc'\n"},
	}
	for _, tc := range cases {
		code, body, _ := httpGet(t, base+tc.path)
		if code != tc.code || body != tc.body {
			t.Fatalf("%s = %d %q, want %d %q", tc.path, code, body, tc.code, tc.body)
		}
	}

	code, body, _ := httpGet(t, base+"/status")
	if code != 200 {
		t.Fatalf("/status = %d %q", code, body)
	}
	status := decodeJSON[statusView](t, body)
	if status.Host != "127.0.0.1" || status.Accounts.Total != len(testSeeds()) {
		t.Fatalf("status: %+v", status)
	}

	code, body, _ = httpGet(t, base+"/sub?uid=ghost")
	if code != 200 || !strings.HasPrefix(body, "proxies:\n") || strings.Contains(body, "urn-ghost") {
		t.Fatalf("/sub unknown uid = %d %q", code, body)
	}

	if code, body, _ = httpGet(t, base+"/locations"); code != 200 || body != "[]" {
		t.Fatalf("/locations empty = %d %q", code, body)
	}

	// POST and DELETE dispatch like GET, exactly like the stdlib handler.
	code, _, _ = httpNoRedirect(t, http.MethodPost, base+"/status")
	if code != 200 {
		t.Fatalf("POST /status = %d", code)
	}
}

func TestLocationsFailureBody(t *testing.T) {
	stub, api := newStubAPI(t)
	stub.mu.Lock()
	stub.locationStatus = 500
	stub.mu.Unlock()
	opts := testOptions(t)
	opts.APIURL = api.URL
	m := newTestManager(t, opts)
	srv := startAPI(t, m)
	code, body, _ := httpGet(t, srv.URL+"/locations")
	if code != 500 || body != "locations unavailable: HTTP Error 500: Internal Server Error\n" {
		t.Fatalf("locations failure = %d %q", code, body)
	}
}

func TestRegisterStatusSubAndDelete(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	m := newTestManager(t, opts)
	srv := startAPI(t, m)

	code, body, _ := httpGet(t, srv.URL+"/register?uid=node1")
	if code != 200 {
		t.Fatalf("register = %d %q", code, body)
	}
	var inst struct {
		UID          string  `json:"uid"`
		Port         int     `json:"port"`
		ProxyURL     string  `json:"proxy"`
		Country      string  `json:"country"`
		Upstream     string  `json:"upstream"`
		Accounts     int     `json:"accounts"`
		CreatedAt    float64 `json:"created_at"`
		RotatedAt    float64 `json:"rotated_at"`
		BackendAlive bool    `json:"backend_alive"`
	}
	if err := json.Unmarshal([]byte(body), &inst); err != nil {
		t.Fatalf("register json %q: %v", body, err)
	}
	if inst.UID != "node1" || inst.Port == 0 || inst.Country != "United States" ||
		inst.Upstream != "" || inst.Accounts != 1 || !inst.BackendAlive || inst.CreatedAt == 0 {
		t.Fatalf("register body: %+v", inst)
	}
	if inst.ProxyURL != "socks5://127.0.0.1:"+strconv.Itoa(inst.Port) {
		t.Fatalf("proxy url: %q", inst.ProxyURL)
	}
	if !strings.Contains(body, `"accounts": 1`) {
		t.Fatalf("pretty json expected: %q", body)
	}

	code, again, _ := httpGet(t, srv.URL+"/register?uid=node1")
	if code != 200 || again != body {
		t.Fatalf("duplicate register = %d %q (first %q)", code, again, body)
	}

	code, sub, _ := httpGet(t, srv.URL+"/sub?uid=node1")
	if code != 200 || !strings.Contains(sub, `- name: "urn-node1"`) ||
		!strings.Contains(sub, "    port: "+strconv.Itoa(inst.Port)) {
		t.Fatalf("/sub = %d %q", code, sub)
	}

	code, country, _ := httpGet(t, srv.URL+"/country?uid=node1&country=JP")
	if code != 200 {
		t.Fatalf("/country = %d %q", code, country)
	}
	updated := decodeJSON[map[string]any](t, country)
	if updated["country"] != "JP" {
		t.Fatalf("country switch: %v", updated)
	}

	code, clash, _ := httpGet(t, srv.URL+"/country?uid=node1&country=JP&proxy=p")
	if code != 400 || clash != "country and proxy are mutually exclusive\n" {
		t.Fatalf("exclusive = %d %q", code, clash)
	}

	code, statusBody, _ := httpGet(t, srv.URL+"/status")
	if code != 200 {
		t.Fatalf("status = %d", code)
	}
	status := decodeJSON[statusView](t, statusBody)
	if len(status.Instances) != 1 {
		t.Fatalf("instances: %+v", status.Instances)
	}
	if status.Instances[0].QuotaLeftBytes == nil || status.Instances[0].QuotaMaxBytes == nil {
		t.Fatalf("main status must include quota fields: %+v", status.Instances[0])
	}

	code, body, _ = httpGet(t, srv.URL+"/delete?uid=node1")
	if code != 200 || body != `{"deleted": true}` {
		t.Fatalf("delete = %d %q", code, body)
	}
	code, body, _ = httpGet(t, srv.URL+"/delete?uid=node1")
	if code != 404 || body != `{"deleted": false}` {
		t.Fatalf("second delete = %d %q", code, body)
	}
}

func TestCooldownRoute(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	m := newTestManager(t, opts)
	srv := startAPI(t, m)

	code, body, _ := httpGet(t, srv.URL+"/cooldown?uid=x")
	if code != 400 || body != "mode must be short or long\n" {
		t.Fatalf("mode missing = %d %q", code, body)
	}
	code, body, _ = httpGet(t, srv.URL+"/cooldown?uid=x&mode=short&cidr=33&target=1.2.3.4")
	if code != 400 || body != "cidr must be 1..32\n" {
		t.Fatalf("cidr = %d %q", code, body)
	}
	code, body, _ = httpGet(t, srv.URL+"/cooldown?uid=ghost&mode=short")
	if code != 404 || body != "no such client\n" {
		t.Fatalf("unknown uid = %d %q", code, body)
	}

	before := float64(time.Now().Unix())
	code, body, _ = httpGet(t, srv.URL+"/cooldown?uid=node1&mode=short&target=1.2.3.4&cidr=24")
	if code != 200 {
		t.Fatalf("put cooldown = %d %q", code, body)
	}
	cool := decodeJSON[cooldownResponse](t, body)
	if cool.UID != "node1" || cool.Target != "1.2.3.4" || cool.CIDR == nil || *cool.CIDR != 24 {
		t.Fatalf("cooldown body: %+v", cool)
	}
	if cool.Until < before+3500 || cool.Until > before+3700 {
		t.Fatalf("short cooldown until = %f", cool.Until)
	}

	code, body, _ = httpGet(t, srv.URL+"/cooldown?uid=node1&mode=long&target=5.6.7.8")
	if code != 200 {
		t.Fatalf("long cooldown = %d", code)
	}
	long := decodeJSON[cooldownResponse](t, body)
	if long.CIDR != nil {
		t.Fatalf("cidr should be null without ip prefix field: %+v", long)
	}
	if long.Until < before+86000 {
		t.Fatalf("long cooldown until = %f", long.Until)
	}

	// A cooldown on a not-yet-registered uid makes register run the fallback
	// pick, which warns when no provider is reachable.
	if code, _, _ = httpGet(t, srv.URL+"/cooldown?uid=node2&mode=short&target=9.9.9.9"); code != 200 {
		t.Fatalf("cooldown for new uid = %d", code)
	}
	code, body, _ = httpGet(t, srv.URL+"/register?uid=node2")
	if code != 200 {
		t.Fatalf("register after cooldown = %d %q", code, body)
	}
	warned := decodeJSON[map[string]any](t, body)
	if warned["warning"] != "cooldown_ignored" {
		t.Fatalf("expected cooldown warning, got %v", warned)
	}
}

func TestDuplicateUIDRegisterSerialized(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	logPath := t.TempDir() + "/fake.log"
	opts.ExtraEnv = []string{"FAKE_URN_LOG=" + logPath, "FAKE_URN_DELAY=0.4"}
	m := newTestManager(t, opts)
	srv := startAPI(t, m)

	type result struct {
		code int
		body string
	}
	results := make(chan result, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, body, _ := httpGet(t, srv.URL+"/register?uid=dup")
			results <- result{code, body}
		}()
	}
	wg.Wait()
	close(results)
	var first, second result
	first = <-results
	second = <-results
	if first.code != 200 || second.code != 200 {
		t.Fatalf("codes: %d %d", first.code, second.code)
	}
	if first.body != second.body {
		t.Fatalf("duplicate register bodies differ:\n%s\n%s", first.body, second.body)
	}
	insts, err := m.st.instances()
	if err != nil {
		t.Fatal(err)
	}
	if len(insts) != 1 {
		t.Fatalf("instances = %d", len(insts))
	}
	records := readFakeLog(t, logPath)
	if len(records) != 1 {
		t.Fatalf("spawn count = %d", len(records))
	}
}

func TestUITokenAliases(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	opts.UIToken = "tok"
	m := newTestManager(t, opts)
	srv := startAPI(t, m)
	base := srv.URL

	code, body, _ := httpGet(t, base+"/")
	if code != 404 || body != "not found\n" {
		t.Fatalf("bare root with token = %d %q", code, body)
	}
	code, body, headers := httpNoRedirect(t, http.MethodGet, base+"/tok")
	if code != 302 || headers.Get("Location") != "/tok/" || body != "" {
		t.Fatalf("token redirect = %d %q %q", code, body, headers.Get("Location"))
	}
	code, body, _ = httpGet(t, base+"/tok/")
	if code != 200 || !strings.Contains(body, "<!doctype html>") {
		t.Fatalf("token ui = %d", code)
	}
	for _, path := range []string{"/tok/status", "/status", "/tok/ui-state", "/ui-state"} {
		if code, _, _ = httpGet(t, base+path); code != 200 {
			t.Fatalf("%s = %d", path, code)
		}
	}
	if code, body, _ = httpGet(t, base+"/tok/nope"); code != 404 || body != "not found\n" {
		t.Fatalf("token unknown = %d %q", code, body)
	}
}

func TestRoarProfileRoutes(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	opts.Profile = ProfileRoar
	m := newTestManager(t, opts)
	srv := startAPI(t, m)

	for _, path := range []string{"/", "/ui-state", "/cooldown?uid=x&mode=short&target=1.2.3.4"} {
		if code, body, _ := httpGet(t, srv.URL+path); code != 404 || body != "not found\n" {
			t.Fatalf("%s = %d %q", path, code, body)
		}
	}
	code, body, _ := httpGet(t, srv.URL+"/register?uid=rn")
	if code != 200 {
		t.Fatalf("roar register = %d %q", code, body)
	}
	code, body, _ = httpGet(t, srv.URL+"/status")
	if code != 200 {
		t.Fatalf("roar status = %d", code)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	instances, _ := doc["instances"].([]any)
	if len(instances) != 1 {
		t.Fatalf("roar instances: %v", doc["instances"])
	}
	item, _ := instances[0].(map[string]any)
	if _, ok := item["quota_left_bytes"]; ok {
		t.Fatalf("roar status must not add quota fields: %v", item)
	}
	if _, ok := item["relays"]; !ok {
		t.Fatalf("roar status missing relays: %v", item)
	}
	// Roar ignores the scope parameter entirely.
	code, body, _ = httpGet(t, srv.URL+"/rotate?uid=ghost&scope=nope")
	if code != 404 || body != "no such client\n" {
		t.Fatalf("roar scope handling = %d %q", code, body)
	}
}

func TestProvidersRouteShape(t *testing.T) {
	stub, api := newStubAPI(t)
	stub.mu.Lock()
	stub.locations = []map[string]any{{
		"location_id": "loc-us", "name": "United States", "country_code": "US",
		"location_type": "country", "provider_count": 1,
	}}
	stub.providers = []map[string]any{{
		"client_id": "p1", "tier": 1, "estimated_bytes_per_second": 123,
		"location": map[string]string{"city": "Town", "region": "State"},
	}}
	stub.mu.Unlock()
	opts := testOptions(t)
	opts.APIURL = api.URL
	m := newTestManager(t, opts)
	srv := startAPI(t, m)

	code, body, _ := httpGet(t, srv.URL+"/providers?country=us")
	if code != 200 {
		t.Fatalf("providers = %d %q", code, body)
	}
	var list []map[string]any
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("providers list: %v", list)
	}
	for _, key := range []string{"id", "tier", "bps", "city", "region"} {
		if _, ok := list[0][key]; !ok {
			t.Fatalf("providers entry missing %s: %v", key, list[0])
		}
	}
	for _, key := range []string{"ip", "sp", "fail", "sp_ts"} {
		if _, ok := list[0][key]; ok {
			t.Fatalf("providers entry leaked %s: %v", key, list[0])
		}
	}
}

func TestUnsupportedMethod501(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	m := newTestManager(t, opts)
	srv := startAPI(t, m)
	code, body, _ := httpNoRedirect(t, http.MethodPut, srv.URL+"/status")
	if code != 501 || !strings.Contains(body, "Unsupported method ('PUT')") {
		t.Fatalf("PUT = %d %q", code, body)
	}
}
