package foxyclient

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testClient(t *testing.T, fxaURL, guardianURL string) *Client {
	t.Helper()
	c := New()
	c.FXABase = fxaURL
	c.Guardian = guardianURL
	c.Now = func() time.Time { return time.Unix(1700000000, 0) }
	c.Nonce = func() []byte { return make([]byte, 6) }
	return c
}

func TestOAuthHawkAndQuota(t *testing.T) {
	var hawk, body string
	fxa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hawk = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		body = string(raw)
		io.WriteString(w, `{"access_token":"at-1"}`)
	}))
	defer fxa.Close()
	guardian := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer at-1" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("X-Quota-Limit", "1000")
		w.Header().Set("X-Quota-Remaining", "250")
		w.Header().Set("X-Quota-Reset", "2026-12-31")
		io.WriteString(w, `{"token":"jwt"}`)
	}))
	defer guardian.Close()

	c := testClient(t, fxa.URL, guardian.URL)
	access, err := c.OAuth(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hawk, `Hawk id="`) || !strings.Contains(hawk, `ts="1700000000"`) {
		t.Fatalf("hawk=%q", hawk)
	}
	var sent map[string]any
	if err := json.Unmarshal([]byte(body), &sent); err != nil ||
		sent["client_id"] != FirefoxClientID || sent["grant_type"] != "fxa-credentials" {
		t.Fatalf("body=%s", body)
	}
	q, err := c.FetchQuota(access)
	if err != nil {
		t.Fatal(err)
	}
	if q.Max != 1000 || q.Left != 250 || q.Reset != "2026-12-31" {
		t.Fatalf("quota=%+v", q)
	}
}

func TestErrnoAndRejected(t *testing.T) {
	fxa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		io.WriteString(w, `{"errno":110,"message":"revoked"}`)
	}))
	defer fxa.Close()
	_, err := testClient(t, fxa.URL, "http://127.0.0.1:1").OAuth(strings.Repeat("cd", 32))
	apiErr, ok := err.(*APIError)
	if !ok || apiErr.Errno != 110 {
		t.Fatalf("err=%v", err)
	}
	rejected := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
	}))
	defer rejected.Close()
	if _, err := testClient(t, fxa.URL, rejected.URL).FetchQuota("x"); err != ErrRejected {
		t.Fatalf("err=%v", err)
	}
}
