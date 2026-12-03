package foxyclient

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	// Mirrors the Python H3ProxySession keepalive tuning: ping an idle
	// connection every 30s and let the QUIC idle timeout (3x) surface a
	// silently dead path, since UDP has no RST.
	h3KeepAlivePeriod = 30 * time.Second
	h3IdleTimeout     = 90 * time.Second
	// Mirrors the Python (and original Go) 1200-byte initial datagram size,
	// which survives low-MTU/lossy links before PMTU discovery shrinks.
	h3InitialPacketSize = 1200
)

// h3Session is one HTTP/3 (QUIC) connection to a Mozilla VPN proxy node.
// Tunnels a SOCKS client's TCP connection as an RFC 9114 CONNECT stream over
// one QUIC connection.
type h3Session struct {
	upstream string
	host     string
	opts     sessionOptions

	tlsCfg    *tls.Config
	quicCfg   *quic.Config
	transport *http3.Transport

	tokenMu sync.RWMutex
	token   string

	conn   *quic.Conn
	client *http3.ClientConn

	closed    atomic.Bool
	closeOnce sync.Once
}

func newH3Session(host string, port int, token string, opts sessionOptions) (*h3Session, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: host,
		NextProtos: []string{"h3"},
	}
	if opts.insecure {
		tlsCfg.InsecureSkipVerify = true
	}
	return &h3Session{
		upstream: net.JoinHostPort(host, strconv.Itoa(port)),
		host:     host,
		opts:     opts,
		tlsCfg:   tlsCfg,
		quicCfg: &quic.Config{
			MaxIdleTimeout:    h3IdleTimeout,
			KeepAlivePeriod:   h3KeepAlivePeriod,
			InitialPacketSize: h3InitialPacketSize,
		},
		transport: &http3.Transport{
			TLSClientConfig:    tlsCfg,
			QUICConfig:         nil, // the connection is dialed explicitly below
			DisableCompression: true,
		},
		token: token,
	}, nil
}

// connect eagerly dials UDP/443 and completes the QUIC/TLS handshake, so the
// worker never reports backend_alive before the upstream is reachable.
func (s *h3Session) connect() error {
	ctx, cancel := context.WithTimeout(context.Background(), s.opts.handshakeTimeout)
	defer cancel()
	conn, err := quic.DialAddr(ctx, s.upstream, s.tlsCfg, s.quicCfg)
	if err != nil {
		return &ProxyError{Msg: fmt.Sprintf("connect to upstream %s failed: %v", s.upstream, err)}
	}
	if proto := conn.ConnectionState().TLS.NegotiatedProtocol; proto != "h3" {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
		return &ProxyError{Msg: fmt.Sprintf("upstream %s did not negotiate HTTP/3 (got %q)", s.upstream, proto)}
	}
	s.conn = conn
	s.client = s.transport.NewClientConn(conn)
	go func() {
		<-conn.Context().Done()
		s.closed.Store(true)
	}()
	return nil
}

func (s *h3Session) UpdateToken(token string) {
	s.tokenMu.Lock()
	s.token = token
	s.tokenMu.Unlock()
}

func (s *h3Session) IsClosed() bool {
	if s.conn != nil {
		select {
		case <-s.conn.Context().Done():
			return true
		default:
		}
	}
	return s.closed.Load()
}

func (s *h3Session) OpenStream(host string, port int) (tunnelStream, error) {
	if s.closed.Load() || s.client == nil {
		return nil, &ProxyError{Msg: "upstream session is closed"}
	}
	s.tokenMu.RLock()
	token := s.token
	s.tokenMu.RUnlock()

	authority := net.JoinHostPort(host, strconv.Itoa(port))
	ctx, cancel := context.WithTimeout(context.Background(), writeByteTimeout)
	defer cancel()
	stream, err := s.client.OpenRequestStream(ctx)
	if err != nil {
		return nil, &ProxyError{Msg: fmt.Sprintf("CONNECT to %s failed: %v", authority, err)}
	}

	// Body stays nil and Proto is left empty here: quic-go treats a CONNECT
	// request with a non-empty, non-HTTP/1.1 Proto as RFC 9220 Extended
	// CONNECT (a :protocol pseudo-header), which is not what the proxy
	// expects.
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: s.upstream},
		Host:   authority,
		Header: make(http.Header),
	}
	req.Header.Set("Proxy-Authorization", "Bearer "+token)
	if err := stream.SendRequestHeader(req); err != nil {
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		return nil, &ProxyError{Msg: fmt.Sprintf("CONNECT to %s failed: %v", authority, err)}
	}

	_ = stream.SetReadDeadline(time.Now().Add(writeByteTimeout))
	resp, err := stream.ReadResponse()
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil {
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		return nil, &ProxyError{Msg: fmt.Sprintf("CONNECT to %s failed: %v", authority, err)}
	}
	// Mirrors the Python/original Go client: accept any 2xx status, not just
	// the literal 200.
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		return nil, &ProxyError{Msg: fmt.Sprintf("upstream refused CONNECT with status %d", resp.StatusCode)}
	}
	return &h3Stream{stream: stream}, nil
}

func (s *h3Session) Close() error {
	s.closed.Store(true)
	var err error
	s.closeOnce.Do(func() {
		if s.client != nil {
			if cerr := s.client.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), ""); cerr != nil {
				err = cerr
			}
		}
		if s.conn != nil {
			_ = s.conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
		}
		_ = s.transport.Close()
	})
	return err
}

type h3Stream struct {
	stream    *http3.RequestStream
	closeOnce sync.Once
}

func (t *h3Stream) Read(p []byte) (int, error) { return t.stream.Read(p) }

// Write bounds each upstream write with the same deadline the HTTP/2 stream
// uses, so a stalled QUIC stream tears the tunnel down instead of hanging it.
func (t *h3Stream) Write(p []byte) (int, error) {
	_ = t.stream.SetWriteDeadline(time.Now().Add(writeByteTimeout))
	return t.stream.Write(p)
}

// CloseWrite half-closes the tunnel by ending the request stream, which the
// proxy turns into a TCP FIN toward the target.
func (t *h3Stream) CloseWrite() error { return t.stream.Close() }

func (t *h3Stream) Close() error {
	t.closeOnce.Do(func() {
		t.stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		t.stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	})
	return nil
}

// newWorkerSession builds and connects one upstream session using the
// transport selected by --http3.
func newWorkerSession(cfg Config, cand proxyCandidate, token string) (upstreamSession, error) {
	opts := sessionOptions{
		handshakeTimeout: cfg.HandshakeTimeout,
		insecure:         cfg.insecureTLS,
	}
	var s upstreamSession
	var err error
	if cfg.HTTP3 {
		s, err = newH3Session(cand.Host, cand.Port, token, opts)
	} else {
		s, err = newH2Session(cand.Host, cand.Port, token, opts)
	}
	if err != nil {
		return nil, err
	}
	type connector interface{ connect() error }
	conn, ok := s.(connector)
	if !ok {
		return nil, &ProxyError{Msg: "upstream session cannot connect"}
	}
	if err := conn.connect(); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}
