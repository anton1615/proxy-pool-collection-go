package foxyclient

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func waitForStatus(t *testing.T, path string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err == nil {
			var raw map[string]any
			if json.Unmarshal(data, &raw) == nil && raw["accepting"] == true {
				return raw
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("status file %s never reported accepting", path)
	return nil
}

func TestRunEndToEndWithFakeControlPlane(t *testing.T) {
	fxa := fakeFxa(t, map[string]string{hawkID(t, "aa"): "access-token"})
	upstream, probes := startH2Echo(t)
	upstreamHost, upstreamPort, err := net.SplitHostPort(upstream.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	payload := fmt.Sprintf(`{"sub":"u","exp":%d,"nbf":%d}`, time.Now().Add(time.Hour).Unix(), time.Now().Add(-time.Minute).Unix())
	guardian := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/fpn/token" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer access-token" {
			t.Errorf("guardian auth = %q", r.Header.Get("Authorization"))
		}
		fmt.Fprintf(w, `{"token":%q}`, "h."+b64url([]byte(payload))+".s")
	}))
	defer guardian.Close()

	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "tokens.txt")
	if err := os.WriteFile(tokenPath, []byte("aa\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	statusPath := filepath.Join(dir, "status", "foxy.json")
	listen := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		SessionToken:     tokenPath,
		Listen:           listen,
		StatusFile:       statusPath,
		Proxy:            net.JoinHostPort(upstreamHost, upstreamPort),
		Guardian:         guardian.URL,
		HandshakeTimeout: 3 * time.Second,
		UpstreamConns:    1,
		MaxConns:         8,
		APITimeout:       3 * time.Second,
		fxaBase:          fxa.URL,
		insecureTLS:      true,
	}
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, testLogger()) }()

	status := waitForStatus(t, statusPath)
	if status["reason"] != "ok" {
		t.Fatalf("status = %+v", status)
	}
	if _, ok := status["pid"].(float64); !ok {
		t.Fatalf("status pid missing: %+v", status)
	}

	conn := dialSocks(t, listen, []byte{socksAuthNoAuth})
	domain := []byte("target.example")
	req := append([]byte{socksVersion, socksCmdConnect, 0, socksAtypDomain, byte(len(domain))}, domain...)
	req = append(req, 0, 80)
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	if rep := readReply(t, conn); rep != socksRepSucceeded {
		t.Fatalf("SOCKS reply = %#x", rep)
	}
	if p := <-probes; p.host != "target.example:80" || p.auth != "Bearer h."+b64url([]byte(payload))+".s" {
		t.Fatalf("CONNECT probe = %+v", p)
	}
	if _, err := conn.Write([]byte("through")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 7)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "through" {
		t.Fatalf("echo = %q", got)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v on clean shutdown", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not stop after context cancel")
	}
	if data, _ := os.ReadFile(statusPath); !strings.Contains(string(data), `"accepting": true`) {
		t.Fatalf("final status = %s", data)
	}
}

func TestRunFailsWhenGuardianRejectsEveryToken(t *testing.T) {
	fxa := fakeFxa(t, map[string]string{hawkID(t, "aa"): "access-token"})
	guardian := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer guardian.Close()
	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "tokens.txt")
	if err := os.WriteFile(tokenPath, []byte("aa\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		SessionToken:     tokenPath,
		Listen:           freePort(t),
		Proxy:            "127.0.0.1:1",
		Guardian:         guardian.URL,
		APITimeout:       2 * time.Second,
		UpstreamConns:    1,
		HandshakeTimeout: 2 * time.Second,
		fxaBase:          fxa.URL,
	}
	err := Run(context.Background(), cfg, testLogger())
	if err == nil {
		t.Fatal("expected a fatal error when Guardian rejects the only token")
	}
	if !strings.Contains(err.Error(), "guardian") {
		t.Fatalf("unexpected error: %v", err)
	}
}
