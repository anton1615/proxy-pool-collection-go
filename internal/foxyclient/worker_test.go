package foxyclient

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testLogger() *log.Logger { return log.New(io.Discard, "", 0) }

func writeTokenFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tokens.txt")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// fakeFxa answers /oauth/token per session-token Hawk id.
func fakeFxa(t *testing.T, accept map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth/token" {
			http.NotFound(w, r)
			return
		}
		auth := r.Header.Get("Authorization")
		access, ok := "", false
		for id, token := range accept {
			if strings.Contains(auth, fmt.Sprintf(`id="%s"`, id)) {
				access, ok = token, true
				break
			}
		}
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"errno":110,"message":"invalid session token"}`)
			return
		}
		fmt.Fprintf(w, `{"access_token":%q,"refresh_token":"r","expires_in":3600,"scope":"s","token_type":"bearer"}`, access)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func hawkID(t *testing.T, token string) string {
	t.Helper()
	h, err := newHawker(token)
	if err != nil {
		t.Fatal(err)
	}
	return h.tokenID
}

func TestAuthenticateInitialSkipsRevokedToken(t *testing.T) {
	srv := fakeFxa(t, map[string]string{
		hawkID(t, "bb"): "access-bb",
	})
	path := writeTokenFile(t, "# comment\n\naa\naa\nbb\n")
	cp, err := newControlPlane(Config{APITimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	cp.fxaBase = srv.URL
	ctrl := &controller{cfg: Config{SessionToken: path}, cp: cp, logger: testLogger()}
	if err := ctrl.authenticateInitial(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := ctrl.accessToken(); got != "access-bb" {
		t.Fatalf("access token = %q", got)
	}
	if ctrl.tokens.activeIndex != 1 {
		t.Fatalf("active index = %d, want 1", ctrl.tokens.activeIndex)
	}
	data, err := os.ReadFile(path + ".state")
	if err != nil {
		t.Fatalf("state file not persisted: %v", err)
	}
	var st tokenState
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatal(err)
	}
	if st.ActiveIndex != 1 {
		t.Fatalf("persisted active_index = %d", st.ActiveIndex)
	}
}

func TestTokenPoolParsingAndChecksum(t *testing.T) {
	path := writeTokenFile(t, "aa\n\n# skip\nbb\naa\n")
	pool, err := loadSessionTokenPool(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(pool.tokens) != 2 || pool.current() != "aa" {
		t.Fatalf("tokens = %v", pool.tokens)
	}
	if next := pool.rotate(); next != "bb" {
		t.Fatalf("rotate = %q", next)
	}
	if next := pool.rotate(); next != "" {
		t.Fatalf("rotate past end = %q", next)
	}

	// Editing the file invalidates the persisted active index.
	if err := os.WriteFile(path, []byte("aa\nbb\ncc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pool2, err := loadSessionTokenPool(path)
	if err != nil {
		t.Fatal(err)
	}
	if pool2.activeIndex != 0 {
		t.Fatalf("stale activation survived checksum change: %d", pool2.activeIndex)
	}
	if _, err := loadSessionTokenPool(writeTokenFile(t, "# nothing\n")); err == nil {
		t.Fatal("expected error for empty token file")
	}
}

func TestStatusFileShape(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "status.json")
	pass := &proxyPass{Claims: proxyPassClaims{Exp: time.Now().Add(time.Hour).Unix()}}
	w := newStatusWriter(path)
	if err := w.write(pass, true, "ok"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"updated_at", "pid", "proxy_pass_expires_at", "seconds_until_expiry", "accepting", "reason"} {
		if _, ok := raw[key]; !ok {
			t.Fatalf("missing key %q in %s", key, data)
		}
	}
	if raw["accepting"] != true || raw["reason"] != "ok" {
		t.Fatalf("unexpected status: %s", data)
	}
	exp, _ := raw["proxy_pass_expires_at"].(string)
	if !strings.HasSuffix(exp, "+00:00") {
		t.Fatalf("expiry is not a UTC isoformat timestamp: %q", exp)
	}
	secs, ok := raw["seconds_until_expiry"].(float64)
	if !ok || secs <= 0 {
		t.Fatalf("seconds_until_expiry = %v", raw["seconds_until_expiry"])
	}

	if err := w.write(nil, false, "starting"); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(path)
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if raw["proxy_pass_expires_at"] != nil || raw["seconds_until_expiry"] != nil {
		t.Fatalf("nil pass should serialize as null: %s", data)
	}
}

func TestAcquireUsablePassActivatesAndRetries(t *testing.T) {
	payload := fmt.Sprintf(`{"sub":"u","exp":%d,"nbf":%d}`, time.Now().Add(time.Hour).Unix(), time.Now().Add(-time.Minute).Unix())
	activated := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/fpn/token":
			if !activated {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprintf(w, `{"token":%q}`, "h."+b64url([]byte(payload))+".s")
		case "/api/v1/fpn/activate":
			activated = true
			fmt.Fprint(w, `{"subscribed":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cp, err := newControlPlane(Config{APITimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctrl := &controller{cfg: Config{Guardian: srv.URL}, cp: cp, logger: testLogger(), auth: &tokenResponse{AccessToken: "access"}}
	pass, err := ctrl.acquireUsablePass(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !activated || pass.RawToken == "" {
		t.Fatalf("activated=%v pass=%+v", activated, pass)
	}
}

func TestRenewalLoopExitsForSupervisorWhenPassUnrenewable(t *testing.T) {
	oldTimeout, oldDelay := proxyPassRenewTimeout, proxyPassRetryDelay
	proxyPassRenewTimeout, proxyPassRetryDelay = 80*time.Millisecond, 5*time.Millisecond
	defer func() { proxyPassRenewTimeout, proxyPassRetryDelay = oldTimeout, oldDelay }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	cp, err := newControlPlane(Config{APITimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctrl := &controller{
		cfg:    Config{Guardian: srv.URL},
		cp:     cp,
		logger: testLogger(),
		status: newStatusWriter(""),
		auth:   &tokenResponse{AccessToken: "access"},
	}
	ctrl.setPass(&proxyPass{Claims: proxyPassClaims{Exp: time.Now().Add(-time.Minute).Unix()}})
	c := make(chan error, 1)
	go func() { c <- ctrl.renewalLoop(context.Background()) }()
	select {
	case err := <-c:
		if err == nil {
			t.Fatal("expected renewal failure error")
		}
		if !strings.Contains(err.Error(), "exiting for supervisor restart") {
			t.Fatalf("unexpected error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("renewal loop did not exit within its budget")
	}
}

func TestMainExitCodes(t *testing.T) {
	if code := Main([]string{"--http3"}); code != 1 {
		t.Fatalf("--http3 without token exit = %d, want 1", code)
	}
	if code := Main([]string{"--upstream-conns", "0"}); code != 2 {
		t.Fatalf("--upstream-conns 0 exit = %d, want 2", code)
	}
	if code := Main([]string{}); code != 1 {
		t.Fatalf("missing token exit = %d, want 1", code)
	}
	if code := Main([]string{"--session-token", filepath.Join(t.TempDir(), "absent"), "--proxy", "127.0.0.1:1"}); code != 1 {
		t.Fatalf("bad token exit = %d, want 1", code)
	}
}

func TestNumericSecondFlagsAccepted(t *testing.T) {
	fs, cfg := FlagSet(io.Discard)
	if err := fs.Parse([]string{"--handshake-timeout", "10", "--idle-timeout", "2.5", "--timeout", "20"}); err != nil {
		t.Fatal(err)
	}
	if cfg.HandshakeTimeout != 10*time.Second || cfg.IdleTimeout != 2500*time.Millisecond || cfg.APITimeout != 20*time.Second {
		t.Fatalf("durations: %v %v %v", cfg.HandshakeTimeout, cfg.IdleTimeout, cfg.APITimeout)
	}
	if err := fs.Parse([]string{"--handshake-timeout", "500ms"}); err != nil {
		t.Fatal(err)
	}
	if cfg.HandshakeTimeout != 500*time.Millisecond {
		t.Fatalf("duration suffix parse = %v", cfg.HandshakeTimeout)
	}
}
