package foxyclient

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	readIdleTimeout  = 30 * time.Second
	pingTimeout      = 15 * time.Second
	writeByteTimeout = 30 * time.Second
)

type sessionOptions struct {
	handshakeTimeout time.Duration
	insecure         bool
}

// tunnelStream is one duplex tunneled TCP connection.
type tunnelStream interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	CloseWrite() error
	Close() error
}

// upstreamSession is one HTTP/2 connection to a Mozilla VPN proxy node.
type upstreamSession interface {
	OpenStream(host string, port int) (tunnelStream, error)
	UpdateToken(token string)
	Close() error
	IsClosed() bool
}

type h2Session struct {
	upstream string
	tlsCfg   *tls.Config
	opts     sessionOptions

	tokenMu sync.RWMutex
	token   string

	transport *http.Transport
	closed    atomic.Bool

	warmMu   sync.Mutex
	warmConn net.Conn
}

func newH2Session(host string, port int, token string, opts sessionOptions) (*h2Session, error) {
	upstream := net.JoinHostPort(host, strconv.Itoa(port))
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: host,
		NextProtos: []string{"h2"},
	}
	if opts.insecure {
		tlsCfg.InsecureSkipVerify = true
	}
	s := &h2Session{upstream: upstream, tlsCfg: tlsCfg, opts: opts, token: token}
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	s.transport = &http.Transport{
		Protocols:          protocols,
		ForceAttemptHTTP2:  true,
		TLSClientConfig:    tlsCfg,
		DisableCompression: true,
		MaxIdleConns:       1,
		MaxConnsPerHost:    1,
		IdleConnTimeout:    0,
		HTTP2: &http.HTTP2Config{
			SendPingTimeout:  readIdleTimeout,
			PingTimeout:      pingTimeout,
			WriteByteTimeout: writeByteTimeout,
		},
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			s.warmMu.Lock()
			if c := s.warmConn; c != nil {
				s.warmConn = nil
				s.warmMu.Unlock()
				return c, nil
			}
			s.warmMu.Unlock()
			dialer := &tls.Dialer{
				NetDialer: &net.Dialer{Timeout: opts.handshakeTimeout},
				Config:    tlsCfg,
			}
			dialCtx, cancel := context.WithTimeout(ctx, opts.handshakeTimeout)
			defer cancel()
			return dialer.DialContext(dialCtx, network, upstream)
		},
	}
	return s, nil
}

// connect eagerly performs the TLS/ALPN handshake and keeps the connection
// for the transport's first request, so backend_alive is never reported
// before the upstream is known reachable.
func (s *h2Session) connect() error {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: s.opts.handshakeTimeout},
		Config:    s.tlsCfg,
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.opts.handshakeTimeout)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "tcp", s.upstream)
	if err != nil {
		return &ProxyError{Msg: fmt.Sprintf("connect to upstream %s failed: %v", s.upstream, err)}
	}
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		conn.Close()
		return &ProxyError{Msg: fmt.Sprintf("upstream %s did not yield a TLS connection", s.upstream)}
	}
	if proto := tlsConn.ConnectionState().NegotiatedProtocol; proto != "" && proto != "h2" {
		conn.Close()
		return &ProxyError{Msg: fmt.Sprintf("upstream %s did not negotiate HTTP/2 (got %q)", s.upstream, proto)}
	}
	s.warmMu.Lock()
	s.warmConn = conn
	s.warmMu.Unlock()
	return nil
}

func (s *h2Session) UpdateToken(token string) {
	s.tokenMu.Lock()
	s.token = token
	s.tokenMu.Unlock()
}

func (s *h2Session) IsClosed() bool { return s.closed.Load() }

func (s *h2Session) OpenStream(host string, port int) (tunnelStream, error) {
	if s.closed.Load() {
		return nil, &ProxyError{Msg: "upstream session is closed"}
	}
	s.tokenMu.RLock()
	token := s.token
	s.tokenMu.RUnlock()

	pr, pw := io.Pipe()
	authority := net.JoinHostPort(host, strconv.Itoa(port))
	req := &http.Request{
		Method:        http.MethodConnect,
		URL:           &url.URL{Scheme: "https", Host: s.upstream},
		Host:          authority,
		Header:        make(http.Header),
		Body:          pr,
		ContentLength: -1,
	}
	req.Header.Set("Proxy-Authorization", "Bearer "+token)
	resp, err := s.transport.RoundTrip(req)
	if err != nil {
		s.closed.Store(true)
		_ = pr.CloseWithError(err)
		return nil, &ProxyError{Msg: fmt.Sprintf("CONNECT to %s failed: %v", authority, err)}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		resp.Body.Close()
		_ = pr.CloseWithError(fmt.Errorf("status %d", resp.StatusCode))
		return nil, &ProxyError{Msg: fmt.Sprintf("upstream refused CONNECT with status %d", resp.StatusCode)}
	}
	return &h2Stream{body: resp.Body, pr: pr, pw: pw, writeTimeout: writeByteTimeout}, nil
}

func (s *h2Session) Close() error {
	s.closed.Store(true)
	s.warmMu.Lock()
	if s.warmConn != nil {
		_ = s.warmConn.Close()
		s.warmConn = nil
	}
	s.warmMu.Unlock()
	s.transport.CloseIdleConnections()
	return nil
}

type h2Stream struct {
	body         io.ReadCloser
	pr           *io.PipeReader
	pw           *io.PipeWriter
	writeTimeout time.Duration
	closeOnce    sync.Once
}

func (t *h2Stream) Read(p []byte) (int, error) { return t.body.Read(p) }

// Write enforces the upstream write-byte deadline: a write that cannot make
// progress within the timeout tears the stream down instead of hanging a
// tunnel forever.
func (t *h2Stream) Write(p []byte) (int, error) {
	done := make(chan error, 1)
	go func() {
		_, err := t.pw.Write(p)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			return 0, err
		}
		return len(p), nil
	case <-time.After(t.writeTimeout):
		_ = t.pw.CloseWithError(&ProxyError{Msg: "write to upstream timed out"})
		<-done
		return 0, &ProxyError{Msg: "write to upstream timed out"}
	}
}

func (t *h2Stream) CloseWrite() error {
	return t.pw.Close()
}

func (t *h2Stream) Close() error {
	var err error
	t.closeOnce.Do(func() {
		err = t.body.Close()
		_ = t.pw.CloseWithError(io.ErrClosedPipe)
		_ = t.pr.CloseWithError(io.ErrClosedPipe)
	})
	return err
}
