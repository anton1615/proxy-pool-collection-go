package urnhub

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// HTTPError carries the non-200 status so callers can treat 429 specially.
type HTTPError struct {
	Code int
	Body string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("urnhub: HTTP %d: %s", e.Code, e.Body)
}

// ErrNoAccount means every seedphrase failed to log in.
var ErrNoAccount = fmt.Errorf("urnhub: no account could log in")

// API is the bringyour.com client. Call mirrors urllib: nil body is a GET,
// otherwise a JSON POST.
type API struct {
	Base string
	HTTP *http.Client
}

// NewAPI builds the production client.
func NewAPI(base string, hc *http.Client) *API {
	if hc == nil {
		hc = &http.Client{}
	}
	return &API{Base: strings.TrimRight(base, "/"), HTTP: hc}
}

// Call performs one request and decodes a JSON object.
func (a *API) Call(ctx context.Context, jwt, path string, body any, timeout time.Duration) (map[string]any, error) {
	method := http.MethodGet
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(raw)
		method = http.MethodPost
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, a.Base+path, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if jwt != "" {
		req.Header.Set("Authorization", "Bearer "+jwt)
	}
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, &HTTPError{Code: resp.StatusCode, Body: strings.TrimSpace(string(msg))}
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// Login exchanges one seedphrase for a by_jwt.
func (a *API) Login(ctx context.Context, seed string) (string, error) {
	var out struct {
		Network struct {
			ByJWT string `json:"by_jwt"`
		} `json:"network"`
	}
	raw, err := json.Marshal(map[string]string{"seedphrase": seed})
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.Base+"/auth/login", bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", &HTTPError{Code: resp.StatusCode, Body: strings.TrimSpace(string(msg))}
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	if out.Network.ByJWT == "" {
		return "", fmt.Errorf("urnhub: login returned empty by_jwt")
	}
	return out.Network.ByJWT, nil
}

// toInt reproduces Python's int(x or 0) over the JSON types the API returns.
func toInt(v any) int64 {
	switch t := v.(type) {
	case nil:
		return 0
	case float64:
		return int64(t)
	case json.Number:
		n, _ := t.Int64()
		return n
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(t), 10, 64)
		return n
	case bool:
		if t {
			return 1
		}
		return 0
	default:
		return 0
	}
}

func truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case float64:
		return t != 0
	case string:
		return t != ""
	case bool:
		return t
	default:
		return true
	}
}
