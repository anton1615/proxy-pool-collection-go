package foxyclient

import (
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The real hosts offer h2. A hello that lets them pick it leaves net/http
// speaking HTTP/1.1 on a closed connection, so the dialer must not.
func TestControlPlaneTransportStaysHTTP11(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Proto)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr := controlPlaneTransport()
	tr.DialTLSContext = dialChrome(pool)
	resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get(srv.URL)
	if err != nil {
		t.Fatalf("GET over the control-plane transport: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "HTTP/1.1" {
		t.Fatalf("status %d proto %q, want 200 HTTP/1.1", resp.StatusCode, body)
	}
}
