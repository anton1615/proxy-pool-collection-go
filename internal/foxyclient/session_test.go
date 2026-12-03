package foxyclient

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type connectProbe struct {
	method  string
	host    string
	auth    string
	proto   string
	refused bool
}

func startH2Echo(t *testing.T) (*httptest.Server, chan connectProbe) {
	t.Helper()
	probes := make(chan connectProbe, 4)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := connectProbe{method: r.Method, host: r.Host, auth: r.Header.Get("Proxy-Authorization"), proto: r.Proto}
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
		w.(http.Flusher).Flush()
		buf := make([]byte, 1024)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				if _, werr := w.Write(buf[:n]); werr != nil {
					return
				}
				w.(http.Flusher).Flush()
			}
			if err != nil {
				return
			}
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, probes
}

func dialTestSession(t *testing.T, srv *httptest.Server) *h2Session {
	t.Helper()
	host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		t.Fatal(err)
	}
	s, err := newH2Session(host, port, "raw-token", sessionOptions{handshakeTimeout: 3 * time.Second, insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.connect(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestH2ConnectDuplexAndHalfClose(t *testing.T) {
	srv, probes := startH2Echo(t)
	s := dialTestSession(t, srv)

	stream, err := s.OpenStream("example.com", 443)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()

	probe := <-probes
	if probe.method != http.MethodConnect {
		t.Fatalf("method = %q", probe.method)
	}
	if probe.proto != "HTTP/2.0" {
		t.Fatalf("proto = %q, want HTTP/2.0", probe.proto)
	}
	if probe.host != "example.com:443" {
		t.Fatalf("authority = %q", probe.host)
	}
	if probe.auth != "Bearer raw-token" {
		t.Fatalf("proxy-authorization = %q", probe.auth)
	}

	msg := []byte("hello duplex")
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

	if err := stream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(stream); err != nil {
		t.Fatal(err)
	}
}

func TestH2ConnectRefusedStatus(t *testing.T) {
	srv, probes := startH2Echo(t)
	s := dialTestSession(t, srv)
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

func TestSessionUpdateToken(t *testing.T) {
	srv, probes := startH2Echo(t)
	s := dialTestSession(t, srv)
	s.UpdateToken("second")
	stream, err := s.OpenStream("example.com", 80)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if p := <-probes; p.auth != "Bearer second" {
		t.Fatalf("auth = %q", p.auth)
	}
}

func TestPoolReplacesClosedSession(t *testing.T) {
	var mu sync.Mutex
	created := 0
	closed := false
	factory := func() (upstreamSession, error) {
		mu.Lock()
		defer mu.Unlock()
		created++
		return &fakeSession{closed: &closed}, nil
	}
	p := newSessionPool(1, factory)
	if err := p.start(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.OpenStream("h", 1, "client"); err != nil {
		t.Fatal(err)
	}
	closed = true
	if _, err := p.OpenStream("h", 1, "client"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if created != 2 {
		t.Fatalf("factory calls = %d, want 2", created)
	}
}

type fakeSession struct {
	closed *bool
}

func (f *fakeSession) OpenStream(string, int) (tunnelStream, error) { return &fakeStream{}, nil }
func (f *fakeSession) UpdateToken(string)                           {}
func (f *fakeSession) Close() error                                 { return nil }
func (f *fakeSession) IsClosed() bool                               { return *f.closed }

type fakeStream struct{}

func (f *fakeStream) Read([]byte) (int, error)    { return 0, io.EOF }
func (f *fakeStream) Write(p []byte) (int, error) { return len(p), nil }
func (f *fakeStream) CloseWrite() error           { return nil }
func (f *fakeStream) Close() error                { return nil }

func TestSessionMarkedClosedWhenUpstreamGone(t *testing.T) {
	srv, _ := startH2Echo(t)
	s := dialTestSession(t, srv)
	stream, err := s.OpenStream("example.com", 443)
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.Close()
	srv.Close()
	if _, err := s.OpenStream("example.com", 443); err == nil {
		t.Fatal("expected an error after the upstream closed")
	}
	if !s.IsClosed() {
		t.Fatal("session should be marked closed after a transport failure")
	}
}
