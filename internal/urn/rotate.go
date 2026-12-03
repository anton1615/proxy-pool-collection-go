package urn

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// RotateResult is the instance document /rotate returns, reduced to the
// fields the rotate5m loop prints.
type RotateResult struct {
	UID          string
	Country      string
	Proxy        string
	Port         int
	BackendAlive bool
	Raw          json.RawMessage
}

// RegisterURL is the instance-ensuring call rotate5m makes first.
func RegisterURL(baseURL, uid string) string {
	return strings.TrimRight(baseURL, "/") + "/register?uid=" + url.QueryEscape(uid)
}

// RotateURL is the full-pool rotate call.
func RotateURL(baseURL, uid string) string {
	return strings.TrimRight(baseURL, "/") + "/rotate?uid=" + url.QueryEscape(uid)
}

// RotateURN reproduces rotate5m/rotate.py's urn leg: ensure the uid exists,
// then rotate. Errors carry the HTTP status and body so a timer log says why.
func RotateURN(ctx context.Context, hc *http.Client, baseURL, uid string) (RotateResult, error) {
	var out RotateResult
	if hc == nil {
		hc = &http.Client{}
	}
	if _, err := getURN(ctx, hc, RegisterURL(baseURL, uid)); err != nil {
		return out, fmt.Errorf("register %s: %w", uid, err)
	}
	raw, err := getURN(ctx, hc, RotateURL(baseURL, uid))
	if err != nil {
		return out, fmt.Errorf("rotate %s: %w", uid, err)
	}
	var body struct {
		UID          string `json:"uid"`
		Country      string `json:"country"`
		Proxy        string `json:"proxy"`
		Port         int    `json:"port"`
		BackendAlive bool   `json:"backend_alive"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return out, fmt.Errorf("rotate %s: %w", uid, err)
	}
	out = RotateResult{
		UID:          body.UID,
		Country:      body.Country,
		Proxy:        body.Proxy,
		Port:         body.Port,
		BackendAlive: body.BackendAlive,
		Raw:          raw,
	}
	return out, nil
}

func getURN(ctx context.Context, hc *http.Client, rawURL string) (json.RawMessage, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return json.RawMessage(body), nil
}
