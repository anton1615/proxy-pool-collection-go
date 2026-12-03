package foxyclient

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	fxaAuthServer   = "https://api.accounts.firefox.com/v1"
	firefoxClientID = "5882386c6d801776"
	oauthScope      = "profile https://identity.mozilla.com/apps/vpn"
	protocolVersion = "identity.mozilla.com/picl/v1/"
	fxaErrnoInvalid = 107
	// fxaMaxChallengeAttempts mirrors the Go client: how many times a
	// control-plane call re-solves Fastly's challenge before giving up.
	fxaMaxChallengeAttempts = 5
)

// tokenResponse is one FxA OAuth token exchange result.
type tokenResponse struct {
	AccessToken  string
	RefreshToken string
	ExpiresIn    int
	Scope        string
	TokenType    string
}

type hawker struct {
	sessionToken string
	tokenID      string
	hmacKey      []byte
	now          func() time.Time
	nonce        func() []byte
}

func newHawker(sessionToken string) (*hawker, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(sessionToken))
	if err != nil {
		return nil, fmt.Errorf("session token: %w", err)
	}
	expanded, err := hkdf.Key(sha256.New, raw, make([]byte, 32), protocolVersion+"sessionToken", 64)
	if err != nil {
		return nil, err
	}
	return &hawker{
		sessionToken: sessionToken,
		tokenID:      hex.EncodeToString(expanded[:32]),
		hmacKey:      expanded[32:],
		now:          time.Now,
		nonce: func() []byte {
			b := make([]byte, 6)
			_, _ = rand.Read(b)
			return b
		},
	}, nil
}

// header builds the Firefox Accounts Hawk authorization header. The nonce is
// a 6-byte random value base64url-encoded without padding.
func (h *hawker) header(method string, u *url.URL, body []byte) string {
	ts := strconv.FormatInt(h.now().Unix(), 10)
	nonceB64 := base64.RawURLEncoding.EncodeToString(h.nonce())
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	payloadHash := ""
	if len(body) > 0 {
		digest := sha256.New()
		digest.Write([]byte("hawk.1.payload\napplication/json\n"))
		digest.Write(body)
		digest.Write([]byte("\n"))
		payloadHash = base64.StdEncoding.EncodeToString(digest.Sum(nil))
	}
	normalized := strings.Join([]string{
		"hawk.1.header", ts, nonceB64, strings.ToUpper(method), path,
		u.Hostname(), port, payloadHash, "", "",
	}, "\n")
	mac := hmac.New(sha256.New, h.hmacKey)
	mac.Write([]byte(normalized))
	header := fmt.Sprintf(`Hawk id="%s", ts="%s", nonce="%s", mac="%s"`,
		h.tokenID, ts, nonceB64, base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	if payloadHash != "" {
		header += fmt.Sprintf(`, hash="%s"`, payloadHash)
	}
	return header
}

// fxaRequest signs a control-plane request with Hawk (when h is non-nil).
func (cp *controlPlane) fxaRequest(ctx context.Context, method, path string, h *hawker, body any) (*responseBytes, error) {
	u, err := url.Parse(cp.fxaBase + path)
	if err != nil {
		return nil, err
	}
	var bodyBytes []byte
	if body != nil {
		bodyBytes, err = json.Marshal(body)
		if err != nil {
			return nil, err
		}
	}
	// Rebuild the Hawk header on every attempt: solving PoW can take long
	// enough for a pre-computed timestamp to age out of FxA's clock-skew
	// tolerance.
	for range fxaMaxChallengeAttempts {
		headers := map[string]string{"Content-Type": "application/json"}
		if h != nil {
			headers["Authorization"] = h.header(method, u, bodyBytes)
		}
		resp, data, err := cp.sendOnce(ctx, method, u.String(), headers, bodyBytes)
		if err != nil {
			return nil, err
		}
		out := &responseBytes{Status: resp.StatusCode, Header: resp.Header, Body: data}
		if resp.StatusCode != http.StatusNotAcceptable {
			return out, nil
		}
		if err := cp.fastly.Solve(ctx, u); err != nil {
			return nil, err
		}
	}
	return nil, &FastlyError{Msg: fmt.Sprintf("FxA challenge did not clear within %d attempts", fxaMaxChallengeAttempts)}
}

func (cp *controlPlane) oauthToken(ctx context.Context, sessionToken string) (*tokenResponse, error) {
	h, err := newHawker(sessionToken)
	if err != nil {
		return nil, err
	}
	body := map[string]any{
		"client_id":   firefoxClientID,
		"grant_type":  "fxa-credentials",
		"scope":       oauthScope,
		"access_type": "offline",
	}
	resp, err := cp.fxaRequest(ctx, "POST", "/oauth/token", h, body)
	if err != nil {
		return nil, err
	}
	if resp.Status >= 400 {
		var parsed struct {
			Errno   int    `json:"errno"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(resp.Body, &parsed)
		return nil, &FxaError{Errno: parsed.Errno, Status: resp.Status, Msg: parsed.Message}
	}
	var data map[string]any
	if err := json.Unmarshal(resp.Body, &data); err != nil {
		return nil, err
	}
	access, _ := data["access_token"].(string)
	if access == "" {
		return nil, &FxaError{Status: resp.Status, Msg: "oauth response did not contain an access_token"}
	}
	in, _ := data["expires_in"].(float64)
	tr := &tokenResponse{
		AccessToken:  access,
		RefreshToken: strAt(data, "refresh_token"),
		ExpiresIn:    int(in),
		Scope:        strAt(data, "scope"),
		TokenType:    strAt(data, "token_type"),
	}
	if tr.Scope == "" {
		tr.Scope = oauthScope
	}
	if tr.TokenType == "" {
		tr.TokenType = "bearer"
	}
	return tr, nil
}

func strAt(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}
