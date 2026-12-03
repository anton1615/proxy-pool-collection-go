package foxyclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	proxyPassClaimTimeTolerance = time.Minute
	proxyPassClaimTimeMaxFuture = 2 * time.Hour
)

// proxyPassClaims are the JWT fields carried by a Guardian proxy pass.
type proxyPassClaims struct {
	Sub string
	Aud string
	Iat int64
	Nbf int64
	Exp int64
	Iss string
}

// proxyPass is one issued Guardian proxy pass plus the quota headers.
type proxyPass struct {
	RawToken    string
	Claims      proxyPassClaims
	ClockOffset time.Duration
	QuotaMax    string
	QuotaLeft   string
	QuotaReset  string
}

func (p *proxyPass) expiresAt() time.Time {
	return time.Unix(p.Claims.Exp, 0).UTC().Add(p.ClockOffset)
}

type entitlement struct {
	Subscribed       bool
	UID              string
	MaxBytes         string
	LimitedBandwidth bool
}

func parseJWTClaims(token string) (proxyPassClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return proxyPassClaims{}, &GuardianError{Msg: "malformed proxy pass token: expected a JWT with at least 2 segments"}
	}
	payloadB64 := parts[1]
	if pad := len(payloadB64) % 4; pad != 0 {
		payloadB64 += strings.Repeat("=", 4-pad)
	}
	payload, err := base64.URLEncoding.DecodeString(payloadB64)
	if err != nil {
		return proxyPassClaims{}, &GuardianError{Msg: fmt.Sprintf("could not decode proxy pass claims: %v", err)}
	}
	var raw map[string]any
	if err := json.Unmarshal(payload, &raw); err != nil {
		return proxyPassClaims{}, &GuardianError{Msg: fmt.Sprintf("could not decode proxy pass claims: %v", err)}
	}
	return proxyPassClaims{
		Sub: strAt(raw, "sub"),
		Aud: strAt(raw, "aud"),
		Iat: int64At(raw, "iat"),
		Nbf: int64At(raw, "nbf"),
		Exp: int64At(raw, "exp"),
		Iss: strAt(raw, "iss"),
	}, nil
}

func int64At(m map[string]any, key string) int64 {
	switch v := m[key].(type) {
	case float64:
		return int64(v)
	case json.Number:
		n, _ := v.Int64()
		return n
	case string:
		n, _ := strconv.ParseInt(v, 10, 64)
		return n
	}
	return 0
}

// detectClaimTimeOffset mirrors the Go client: prefer accepting the claims
// unshifted when the whole validity window plausibly contains now; otherwise
// try the machine's own UTC offset and every 15-minute shift from -12h to
// +14h, returning the first shift that makes the window plausible.
func detectClaimTimeOffset(claims proxyPassClaims, now time.Time) time.Duration {
	if claims.Exp == 0 {
		return 0
	}
	rawExp := time.Unix(claims.Exp, 0).UTC()
	rawStart := claimStartTime(claims)

	if rawStart != nil {
		if !rawStart.Before(rawExp) {
			return 0
		}
		if within(rawStart.Add(-proxyPassClaimTimeTolerance), rawExp.Add(proxyPassClaimTimeTolerance), now) {
			return 0
		}
	} else if expirationLooksFresh(now, rawExp) {
		return 0
	}

	for _, offset := range offsetCandidates(now) {
		shiftedExp := rawExp.Add(offset)
		if rawStart != nil {
			shiftedStart := rawStart.Add(offset)
			if within(shiftedStart.Add(-proxyPassClaimTimeTolerance), shiftedExp.Add(proxyPassClaimTimeTolerance), now) {
				return offset
			}
		} else if expirationLooksFresh(now, shiftedExp) {
			return offset
		}
	}
	return 0
}

func claimStartTime(claims proxyPassClaims) *time.Time {
	if claims.Nbf != 0 {
		t := time.Unix(claims.Nbf, 0).UTC()
		return &t
	}
	if claims.Iat != 0 {
		t := time.Unix(claims.Iat, 0).UTC()
		return &t
	}
	return nil
}

func expirationLooksFresh(now, exp time.Time) bool {
	if exp.Before(now.Add(-proxyPassClaimTimeTolerance)) {
		return false
	}
	return !exp.After(now.Add(proxyPassClaimTimeMaxFuture))
}

func within(start, end, t time.Time) bool {
	return !t.Before(start) && !t.After(end)
}

func offsetCandidates(now time.Time) []time.Duration {
	seen := map[time.Duration]bool{}
	var out []time.Duration
	add := func(d time.Duration) {
		if d == 0 || seen[d] {
			return
		}
		seen[d] = true
		out = append(out, d)
	}
	if _, local := now.Zone(); local != 0 {
		add(time.Duration(local) * time.Second)
	}
	for minutes := -12 * 60; minutes <= 14*60; minutes += 15 {
		add(time.Duration(minutes) * time.Minute)
	}
	return out
}

func (cp *controlPlane) fetchProxyPass(ctx context.Context, endpoint, accessToken string) (*proxyPass, error) {
	u := strings.TrimRight(endpoint, "/") + "/api/v1/fpn/token"
	resp, err := cp.guardianRequest(ctx, "GET", u, accessToken, nil)
	if err != nil {
		return nil, err
	}
	switch {
	case resp.Status == http.StatusUnauthorized || resp.Status == http.StatusForbidden:
		return nil, errTokenInvalid
	case resp.Status == http.StatusTooManyRequests:
		return nil, errQuotaExceeded
	case resp.Status != http.StatusOK:
		return nil, &GuardianError{Status: resp.Status, Msg: readErrorBody(resp.Body)}
	}
	var body struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(resp.Body, &body); err != nil {
		return nil, &GuardianError{Msg: fmt.Sprintf("could not parse proxy pass response: %v", err)}
	}
	if body.Token == "" {
		return nil, &GuardianError{Msg: "proxy pass response did not contain a token"}
	}
	claims, err := parseJWTClaims(body.Token)
	if err != nil {
		return nil, err
	}
	return &proxyPass{
		RawToken:    body.Token,
		Claims:      claims,
		ClockOffset: detectClaimTimeOffset(claims, time.Now()),
		QuotaMax:    resp.Header.Get("X-Quota-Limit"),
		QuotaLeft:   resp.Header.Get("X-Quota-Remaining"),
		QuotaReset:  resp.Header.Get("X-Quota-Reset"),
	}, nil
}

func (cp *controlPlane) guardianRequest(ctx context.Context, method, rawURL, accessToken string, body []byte) (*responseBytes, error) {
	headers := map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Bearer " + accessToken,
	}
	return cp.do(ctx, method, rawURL, headers, body)
}

func parseEntitlement(body []byte) (*entitlement, error) {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, err
	}
	subscribed, _ := raw["subscribed"].(bool)
	limited, _ := raw["limited_bandwidth"].(bool)
	maxBytes := ""
	switch v := raw["maxBytes"].(type) {
	case string:
		maxBytes = v
	case float64:
		maxBytes = strconv.FormatInt(int64(v), 10)
	}
	uid := strAt(raw, "uid")
	if uid == "" {
		if v, ok := raw["uid"].(float64); ok {
			uid = strconv.FormatInt(int64(v), 10)
		}
	}
	return &entitlement{
		Subscribed:       subscribed,
		UID:              uid,
		MaxBytes:         maxBytes,
		LimitedBandwidth: limited,
	}, nil
}

func (cp *controlPlane) fetchUserInfo(ctx context.Context, endpoint, accessToken string) (*entitlement, error) {
	u := strings.TrimRight(endpoint, "/") + "/api/v1/fpn/status"
	resp, err := cp.guardianRequest(ctx, "GET", u, accessToken, nil)
	if err != nil {
		return nil, err
	}
	if resp.Status != http.StatusOK {
		return nil, &GuardianError{Status: resp.Status, Msg: readErrorBody(resp.Body)}
	}
	return parseEntitlement(resp.Body)
}

func (cp *controlPlane) activateGuardian(ctx context.Context, endpoint, accessToken string) (*entitlement, error) {
	u := strings.TrimRight(endpoint, "/") + "/api/v1/fpn/activate"
	resp, err := cp.guardianRequest(ctx, "POST", u, accessToken, nil)
	if err != nil {
		return nil, err
	}
	if resp.Status != http.StatusOK {
		return nil, &GuardianError{Status: resp.Status, Msg: readErrorBody(resp.Body)}
	}
	return parseEntitlement(resp.Body)
}
