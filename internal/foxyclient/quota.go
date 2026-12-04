// Package foxyclient holds the Go FxA/Guardian control plane and the
// H2/H3 CONNECT worker (foxy-backend) that replaces the Python client.
package foxyclient

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	FXAServer       = "https://api.accounts.firefox.com/v1"
	FirefoxClientID = "5882386c6d801776"
	OAuthScope      = "profile https://identity.mozilla.com/apps/vpn"
	guardianDefault = "https://vpn.mozilla.org"
	// Fastly answers the MozillaVPN/2.35 UA with 406 and then a captcha
	// challenge on the FxA host. The live Python client was patched to drop it
	// and sends httpx's default UA, which passes; match that.
	userAgent = "python-httpx/0.29.0"
)

// Quota is the Guardian proxy-pass quota snapshot.
type Quota struct {
	Max   int64
	Left  int64
	Reset string
}

// APIError carries the FxA errno (110 = session revoked).
type APIError struct {
	Errno  int
	Status int
	Msg    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("fxa: HTTP %d errno %d: %s", e.Status, e.Errno, e.Msg)
}

// ErrRejected marks a Guardian 401/403 (entitlement may need activation).
var ErrRejected = errors.New("guardian rejected access token")

// ErrQuotaExceeded marks a Guardian 429.
var ErrQuotaExceeded = errors.New("guardian proxy quota exceeded")

// Client performs the probe exchanges.
type Client struct {
	HTTP     *http.Client
	FXABase  string
	Guardian string
	Now      func() time.Time
	Nonce    func() []byte
}

// New builds a client with production defaults.
func New() *Client {
	return &Client{HTTP: &http.Client{Timeout: 30 * time.Second, Transport: controlPlaneTransport()},
		FXABase: FXAServer, Guardian: guardianDefault,
		Now: time.Now, Nonce: func() []byte {
			b := make([]byte, 6)
			_, _ = rand.Read(b)
			return b
		}}
}

// SessionToken reads a token from one line of a token file.
func SessionToken(line string) string {
	return strings.TrimSpace(line)
}

func hkdfKey(secret []byte, info string, n int) ([]byte, error) {
	return hkdf.Key(sha256.New, secret, make([]byte, 32), info, n)
}

// hawkHeader builds the Firefox Accounts Hawk authorization header.
func hawkHeader(sessionToken string, now time.Time, nonce []byte, method, rawPath, host string, port int, body []byte) (string, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(sessionToken))
	if err != nil {
		return "", fmt.Errorf("session token: %w", err)
	}
	expanded, err := hkdfKey(raw, protocolVersion+"sessionToken", 64)
	if err != nil {
		return "", err
	}
	tokenID := hex.EncodeToString(expanded[:32])
	key := expanded[32:]
	ts := strconv.FormatInt(now.Unix(), 10)
	nonceB64 := base64.RawURLEncoding.EncodeToString(nonce)
	payloadHash := ""
	if len(body) > 0 {
		h := sha256.New()
		h.Write([]byte("hawk.1.payload\napplication/json\n"))
		h.Write(body)
		h.Write([]byte("\n"))
		payloadHash = base64.StdEncoding.EncodeToString(h.Sum(nil))
	}
	normalized := strings.Join([]string{"hawk.1.header", ts, nonceB64,
		strings.ToUpper(method), rawPath, host, strconv.Itoa(port), payloadHash, "", ""}, "\n")
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(normalized))
	header := fmt.Sprintf(`Hawk id="%s", ts="%s", nonce="%s", mac="%s"`,
		tokenID, ts, nonceB64, base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	if payloadHash != "" {
		header += fmt.Sprintf(`, hash="%s"`, payloadHash)
	}
	return header, nil
}

// OAuth exchanges a session token for an access token. A fresh exchange on
// every call is deliberate: a cached token can outlive a revoked session.
func (c *Client) OAuth(sessionToken string) (string, error) {
	body, _ := json.Marshal(map[string]any{
		"client_id": FirefoxClientID, "grant_type": "fxa-credentials",
		"scope": OAuthScope, "access_type": "offline"})
	u, _ := url.Parse(c.FXABase + "/oauth/token")
	header, err := hawkHeader(sessionToken, c.Now(), c.Nonce(), "POST", u.Path, u.Hostname(), 443, body)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequest("POST", u.String(), bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Authorization", header)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		var e struct {
			Errno   int    `json:"errno"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &e)
		if e.Message == "" {
			e.Message = strings.TrimSpace(string(data))
			if e.Message == "" {
				e.Message = fmt.Sprintf("HTTP %d", resp.StatusCode)
			}
		}
		return "", &APIError{Errno: e.Errno, Status: resp.StatusCode, Msg: e.Message}
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.AccessToken == "" {
		return "", errors.New("fxa: response without access_token")
	}
	return out.AccessToken, nil
}

func (c *Client) guardianGet(path, access string) (*http.Response, error) {
	req, err := http.NewRequest("GET", strings.TrimRight(c.Guardian, "/")+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Authorization", "Bearer "+access)
	return c.HTTP.Do(req)
}

// FetchQuota reads GET /api/v1/fpn/token (proxy pass) headers.
func (c *Client) FetchQuota(access string) (Quota, error) {
	resp, err := c.guardianGet("/api/v1/fpn/token", access)
	if err != nil {
		return Quota{}, err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return Quota{}, ErrRejected
	case resp.StatusCode == 429:
		return Quota{}, ErrQuotaExceeded
	case resp.StatusCode != 200:
		return Quota{}, fmt.Errorf("guardian: HTTP %d", resp.StatusCode)
	}
	return Quota{Max: atoi(resp.Header.Get("X-Quota-Limit")),
		Left:  atoi(resp.Header.Get("X-Quota-Remaining")),
		Reset: resp.Header.Get("X-Quota-Reset")}, nil
}

// Activate re-activates the VPN entitlement (idempotent, like the client).
func (c *Client) Activate(access string) error {
	req, err := http.NewRequest("POST", strings.TrimRight(c.Guardian, "/")+"/api/v1/fpn/activate", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Authorization", "Bearer "+access)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != 200 {
		return fmt.Errorf("guardian activate: HTTP %d", resp.StatusCode)
	}
	return nil
}

func atoi(s string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n
}
