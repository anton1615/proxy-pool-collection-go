package foxyclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"time"

	utls "github.com/refraction-networking/utls"
)

// noH2 keeps net/http on HTTP/1.1 for https: it cannot run HTTP/2 over a
// uTLS connection, and a server that negotiated h2 closes one.
var noH2 = map[string]func(string, *tls.Conn) http.RoundTripper{}

// controlPlaneTransport carries the FxA, Guardian and Remote-Settings calls.
// Its ClientHello is Chrome's rather than Go's: on the oauth/token body
// Fastly answers Go's fingerprint with 406 and then a captcha challenge,
// whatever the User-Agent, and Chrome's passes.
func controlPlaneTransport() *http.Transport {
	return &http.Transport{
		DialTLSContext:     dialChrome(nil),
		TLSNextProto:       noH2,
		DisableCompression: true,
		MaxIdleConns:       16,
		IdleConnTimeout:    90 * time.Second,
	}
}

// dialChrome dials addr and completes the TLS handshake with Chrome's
// ClientHello, offering http/1.1 only. roots nil means the system roots.
func dialChrome(roots *x509.CertPool) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		raw, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			raw.Close()
			return nil, err
		}
		tlsCfg := &utls.Config{ServerName: host, MinVersion: utls.VersionTLS12, RootCAs: roots}
		conn := utls.UClient(raw, tlsCfg, utls.HelloChrome_Auto)
		if err := conn.BuildHandshakeState(); err != nil {
			raw.Close()
			return nil, err
		}
		for _, ext := range conn.Extensions {
			if a, ok := ext.(*utls.ALPNExtension); ok {
				a.AlpnProtocols = []string{"http/1.1"}
			}
		}
		// Rebuilt so the hello written on the wire carries the new ALPN list.
		if err := conn.BuildHandshakeState(); err != nil {
			raw.Close()
			return nil, err
		}
		if err := conn.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		return conn, nil
	}
}
