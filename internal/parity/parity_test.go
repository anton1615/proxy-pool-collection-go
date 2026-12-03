package parity

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func server(t *testing.T, started int, ts float64) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/status" {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"nodes": []any{}, "started": started, "ts": ts})
			return
		}
		http.NotFound(w, r)
	}))
}

func TestCompareIdenticalAndMasked(t *testing.T) {
	a := server(t, 1, 10)
	defer a.Close()
	b := server(t, 1, 99)
	defer b.Close()
	cases := []Case{{Method: "GET", Path: "/status"}}
	diffs, err := Compare(context.Background(), a.URL, b.URL, cases, Options{Mask: []string{"ts"}})
	if err != nil || len(diffs) != 0 {
		t.Fatalf("diffs=%v err=%v", diffs, err)
	}
	diffs, err = Compare(context.Background(), a.URL, b.URL, cases, Options{})
	if err != nil || len(diffs) != 1 {
		t.Fatalf("unmasked diffs=%v err=%v", diffs, err)
	}
}

func TestCompareDrift(t *testing.T) {
	a := server(t, 1, 0)
	defer a.Close()
	b := server(t, 2, 0)
	defer b.Close()
	diffs, err := Compare(context.Background(), a.URL, b.URL,
		[]Case{{Path: "/status"}}, Options{Mask: []string{"ts"}})
	if err != nil || len(diffs) != 1 || diffs[0].Path != "GET /status" {
		t.Fatalf("diffs=%v err=%v", diffs, err)
	}
}

func TestParseCase(t *testing.T) {
	for _, in := range []string{"/status", "post /register?uid=x"} {
		if _, err := ParseCase(in); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
	}
	if _, err := ParseCase("nope"); err == nil {
		t.Fatal("wanted error")
	}
}
