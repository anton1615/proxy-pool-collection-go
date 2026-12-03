package foxyclient

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func h3TestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "foxyworker-h3-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// startH3Echo serves CONNECT tunnels over HTTP/3 on loopback UDP. The server
// echoes every byte and closes the response stream when the client ends its
// request stream.
func startH3Echo(t *testing.T) (host string, port int, probes chan connectProbe) {
	t.Helper()
	probes = make(chan connectProbe, 4)
	srv := &http3.Server{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{h3TestCertificate(t)},
			NextProtos:   []string{"h3"},
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := connectProbe{
				method: r.Method,
				host:   r.Host,
				auth:   r.Header.Get("Proxy-Authorization"),
				proto:  r.Proto,
			}
			if r.Method != http.MethodConnect {
				probes <- p
				http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
				return
			}
			if r.Host == "refused.example:443" {
				p.refused = true
				probes <- p
				w.WriteHeader(http.StatusForbidden)
				return
			}
			probes <- p
			w.WriteHeader(http.StatusOK)
			rc := http.NewResponseController(w)
			if err := rc.Flush(); err != nil {
				return
			}
			buf := make([]byte, 1024)
			for {
				n, err := r.Body.Read(buf)
				if n > 0 {
					if _, werr := w.Write(buf[:n]); werr != nil {
						return
					}
					if ferr := rc.Flush(); ferr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}),
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(pc) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = pc.Close()
		select {
		case err := <-serveErr:
			if err != nil && err != http.ErrServerClosed {
				t.Logf("h3 echo server exited: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Log("h3 echo server did not stop")
		}
	})
	addr := pc.LocalAddr().(*net.UDPAddr)
	return addr.IP.String(), addr.Port, probes
}

func dialTestH3Session(t *testing.T, host string, port int) *h3Session {
	t.Helper()
	s, err := newH3Session(host, port, "raw-token", sessionOptions{handshakeTimeout: 3 * time.Second, insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.connect(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestH3ConnectDuplexAndHalfClose(t *testing.T) {
	host, port, probes := startH3Echo(t)
	s := dialTestH3Session(t, host, port)

	stream, err := s.OpenStream("example.com", 443)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()

	probe := <-probes
	if probe.method != http.MethodConnect {
		t.Fatalf("method = %q", probe.method)
	}
	if probe.proto != "HTTP/3.0" {
		t.Fatalf("proto = %q, want HTTP/3.0", probe.proto)
	}
	if probe.host != "example.com:443" {
		t.Fatalf("authority = %q", probe.host)
	}
	if probe.auth != "Bearer raw-token" {
		t.Fatalf("proxy-authorization = %q", probe.auth)
	}

	msg := []byte("hello h3 duplex")
	if _, err := stream.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(stream, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo = %q", got)
	}

	// The same QUIC connection must carry a second tunnel.
	second, err := s.OpenStream("example.org", 8443)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if p := <-probes; p.host != "example.org:8443" {
		t.Fatalf("second authority = %q", p.host)
	}
	if _, err := second.Write([]byte("second")); err != nil {
		t.Fatal(err)
	}
	got = make([]byte, 6)
	if _, err := io.ReadFull(second, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "second" {
		t.Fatalf("second echo = %q", got)
	}

	if err := stream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, stream)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("drain after half-close: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("response stream did not close after request half-close")
	}
}

func TestH3ConnectRefusedStatus(t *testing.T) {
	host, port, probes := startH3Echo(t)
	s := dialTestH3Session(t, host, port)
	_, err := s.OpenStream("refused.example", 443)
	if err == nil {
		t.Fatal("expected refusal")
	}
	if p := <-probes; !p.refused {
		t.Fatalf("unexpected probe: %+v", p)
	}
	if _, ok := err.(*ProxyError); !ok {
		t.Fatalf("error type = %T (%v)", err, err)
	}
}

// TestNewWorkerSessionSelectsTransport pins the flag-off path: without
// --http3 the worker still uses the HTTP/2 session.
func TestNewWorkerSessionSelectsTransport(t *testing.T) {
	srv, probes := startH2Echo(t)
	host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		t.Fatal(err)
	}
	cfg := Config{HandshakeTimeout: 3 * time.Second, insecureTLS: true}
	s, err := newWorkerSession(cfg, proxyCandidate{Host: host, Port: port}, "conn-token")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, ok := s.(*h2Session); !ok {
		t.Fatalf("session type = %T, want *h2Session", s)
	}
	stream, err := s.OpenStream("flagoff.example", 443)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if p := <-probes; p.auth != "Bearer conn-token" {
		t.Fatalf("proxy-authorization = %q", p.auth)
	}
}
