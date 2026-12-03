package urn

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestRotateFallbackKeepsOriginalAndReportsUnchanged(t *testing.T) {
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	m := newTestManager(t, opts)
	writeHubOpen(t, opts, m.nowFloat(), providerMaps(
		map[string]any{"id": "dead-prov", "ip": "9.9.9.9", "sp": 10.0, "fail": 0},
	))
	srv := startAPI(t, m)

	code, body, _ := httpGet(t, srv.URL+"/register?uid=r1&proxy=dead-prov")
	if code != 200 {
		t.Fatalf("register = %d %q", code, body)
	}
	inst := decodeJSON[map[string]any](t, body)
	if inst["backend_alive"] != false {
		t.Fatalf("dead provider registered alive: %v", inst)
	}
	if inst["upstream"] != "dead-prov" {
		t.Fatalf("upstream: %v", inst["upstream"])
	}

	// Pin the instance to a proxy without a country so the rotate fallback has
	// a usable original selection (the live country default makes the
	// fallback raise the mutual-exclusion error instead).
	code, countryBody, _ := httpGet(t, srv.URL+"/country?uid=r1&proxy=dead-prov")
	if code != 404 || countryBody != "no such client\n" {
		t.Fatalf("/country to dead provider = %d %q", code, countryBody)
	}

	code, body, _ = httpGet(t, srv.URL+"/rotate?uid=r1")
	if code != http.StatusInternalServerError {
		t.Fatalf("rotate = %d %q", code, body)
	}
	rotated := decodeJSON[map[string]any](t, body)
	if rotated["backend_alive"] != false || rotated["upstream"] != "dead-prov" {
		t.Fatalf("fallback instance: %v", rotated)
	}
	if !strings.Contains(rotated["warning"].(string), "unchanged") {
		t.Fatalf("fallback warning: %v", rotated["warning"])
	}
}

func TestRotateSuccessThroughExitCheck(t *testing.T) {
	echo := startEcho(t)
	_, api := newStubAPI(t)
	opts := testOptions(t)
	opts.APIURL = api.URL
	opts.ExtraEnv = []string{"FAKE_URN_TARGET=" + echo.Addr().String()}
	m := newTestManager(t, opts)
	writeHubOpen(t, opts, m.nowFloat(), providerMaps(
		map[string]any{"id": "prov-good", "ip": "8.8.8.8", "sp": 10.0, "fail": 0},
	))
	srv := startAPI(t, m)

	if code, body, _ := httpGet(t, srv.URL+"/register?uid=s1"); code != 200 {
		t.Fatalf("register = %d %q", code, body)
	}
	code, body, _ := httpGet(t, srv.URL+"/rotate?uid=s1&scope=wat")
	if code != 400 || body != "scope must be global\n" {
		t.Fatalf("scope = %d %q", code, body)
	}
	code, body, _ = httpGet(t, srv.URL+"/rotate?uid=s1")
	if code != 200 {
		t.Fatalf("rotate = %d %q", code, body)
	}
	rotated := decodeJSON[map[string]any](t, body)
	if rotated["upstream"] != "prov-good" || rotated["backend_alive"] != true {
		t.Fatalf("rotate body: %v", rotated)
	}
	if _, ok := rotated["warning"]; ok {
		t.Fatalf("unexpected warning: %v", rotated)
	}
}

func TestRotateURNBuilder(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/register":
			_ = json.NewEncoder(w).Encode(map[string]any{"uid": r.URL.Query().Get("uid"), "port": 21000})
		case "/rotate":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"uid": "u1", "country": "", "proxy": "prov-1", "port": 21000, "backend_alive": true,
			})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	result, err := RotateURN(context.Background(), srv.Client(), srv.URL, "u1")
	if err != nil {
		t.Fatal(err)
	}
	if result.UID != "u1" || result.Proxy != "prov-1" || result.Port != 21000 || !result.BackendAlive {
		t.Fatalf("result: %+v", result)
	}
	mu.Lock()
	order := append([]string(nil), calls...)
	mu.Unlock()
	if len(order) != 2 || order[0] != "/register" || order[1] != "/rotate" {
		t.Fatalf("call order: %v", order)
	}
	if RegisterURL("http://h/", "a b") != "http://h/register?uid=a+b" {
		t.Fatalf("register url: %s", RegisterURL("http://h/", "a b"))
	}
	if RotateURL("http://h/", "u1") != "http://h/rotate?uid=u1" {
		t.Fatalf("rotate url: %s", RotateURL("http://h/", "u1"))
	}
}

func TestRotateURNErrorCarriesStatusAndBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/register" {
			w.WriteHeader(200)
			return
		}
		w.WriteHeader(503)
		_, _ = w.Write([]byte("boom"))
	}))
	defer srv.Close()
	_, err := RotateURN(context.Background(), srv.Client(), srv.URL, "u1")
	if err == nil || !strings.Contains(err.Error(), "503") || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("error: %v", err)
	}
}
