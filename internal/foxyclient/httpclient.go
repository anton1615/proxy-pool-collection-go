package foxyclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"time"
)

// proxyEnvVars is checked in the same order common CLI tools use: an
// explicit all-protocols override first, then protocol-specific vars,
// uppercase before lowercase.
var proxyEnvVars = []string{"ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"}

// normalizeProxyURL rewrites the bare "socks://" alias that v2ray/Xray/Clash
// style tooling exports into the "socks5://" scheme Go's transport accepts.
func normalizeProxyURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if strings.EqualFold(u.Scheme, "socks") {
		u.Scheme = "socks5"
		return u.String(), nil
	}
	return raw, nil
}

func envProxyURL() string {
	for _, key := range proxyEnvVars {
		if v := os.Getenv(key); v != "" {
			return v
		}
	}
	return ""
}

// controlPlane is the shared FxA/Guardian/Remote-Settings HTTP client. The
// cookie jar is shared with the Fastly solver, and the solver reuses the same
// transport so the challenge is solved through the same exit IP.
type controlPlane struct {
	client  *http.Client
	jar     http.CookieJar
	fastly  *fastlySolver
	fxaBase string
}

func newControlPlane(cfg Config) (*controlPlane, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	proxy := cfg.APIProxy
	if proxy == "" {
		proxy = envProxyURL()
	}
	tr := controlPlaneTransport()
	if proxy != "" {
		normalized, err := normalizeProxyURL(proxy)
		if err != nil {
			return nil, err
		}
		pu, err := url.Parse(normalized)
		if err != nil {
			return nil, err
		}
		// The transport dials a proxy itself and owns the CONNECT exchange,
		// so a proxied call keeps Go's own ClientHello.
		// shortcut: Fastly may challenge the Go fingerprint through a proxy, upgrade when a proxied worker must pass
		tr = &http.Transport{
			Proxy:               http.ProxyURL(pu),
			ForceAttemptHTTP2:   true,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			DisableCompression:  true,
			MaxIdleConns:        16,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: cfg.APITimeout,
		}
	}
	client := &http.Client{
		Transport: tr,
		Jar:       jar,
		Timeout:   cfg.APITimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	base := fxaAuthServer
	if cfg.fxaBase != "" {
		base = cfg.fxaBase
	}
	cp := &controlPlane{client: client, jar: jar, fxaBase: base}
	cp.fastly = &fastlySolver{
		client: client,
		jar:    jar,
		bases:  []string{fxaAPIHost, fxaSiteURL},
	}
	return cp, nil
}

// responseBytes is a fully read control-plane response so callers can inspect
// status, headers and body without holding a stream.
type responseBytes struct {
	Status int
	Header http.Header
	Body   []byte
}

// sendOnce performs one request with the given headers and reads the whole
// response. It does not solve Fastly challenges; callers decide how to retry.
func (cp *controlPlane) sendOnce(ctx context.Context, method, rawURL string, headers map[string]string, body []byte) (*http.Response, []byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rdr)
	if err != nil {
		return nil, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", userAgent)
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "application/json")
	}
	resp, err := cp.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, nil, err
	}
	return resp, data, nil
}

// do sends one authorized request, transparently solving a Fastly 406 once
// and replaying the request.
func (cp *controlPlane) do(ctx context.Context, method, rawURL string, headers map[string]string, body []byte) (*responseBytes, error) {
	resp, data, err := cp.sendOnce(ctx, method, rawURL, headers, body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotAcceptable {
		if err := cp.fastly.Solve(ctx, resp.Request.URL); err != nil {
			return nil, err
		}
		resp, data, err = cp.sendOnce(ctx, method, rawURL, headers, body)
		if err != nil {
			return nil, err
		}
	}
	return &responseBytes{Status: resp.StatusCode, Header: resp.Header, Body: data}, nil
}

func readErrorBody(body []byte) string {
	const limit = 2048
	if len(body) > limit {
		body = body[:limit]
	}
	return string(body)
}
