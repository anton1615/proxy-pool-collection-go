package urn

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

// apiError mirrors urllib.error.HTTPError's message shape so the 500 bodies
// the wrapper returns for /locations and /providers stay readable.
type apiError struct {
	Code int
}

func (e *apiError) Error() string {
	return fmt.Sprintf("HTTP Error %d: %s", e.Code, http.StatusText(e.Code))
}

// loginRejected mirrors urnpool.py's LoginRejected: str(exc) is the first 12
// characters of the seedphrase.
type loginRejected struct {
	seed string
}

func (e *loginRejected) Error() string {
	if len(e.seed) > 12 {
		return e.seed[:12]
	}
	return e.seed
}

// apiClient talks to api.bringyour.com. Every call takes an explicit timeout,
// like urllib's per-request timeout argument.
type apiClient struct {
	base  string
	hc    *http.Client
	sleep func(time.Duration)
}

func newAPIClient(base string, hc *http.Client) *apiClient {
	if hc == nil {
		hc = &http.Client{}
	}
	return &apiClient{base: strings.TrimRight(base, "/"), hc: hc, sleep: time.Sleep}
}

func (c *apiClient) request(ctx context.Context, method, path string, body []byte,
	bearer string, timeout time.Duration) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, c.base+path, rdr)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if path != "/auth/login" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, &apiError{Code: resp.StatusCode}
	}
	return payload, nil
}

func (c *apiClient) login(ctx context.Context, seedphrase string) (string, error) {
	body, err := json.Marshal(map[string]string{"seedphrase": seedphrase})
	if err != nil {
		return "", err
	}
	payload, err := c.request(ctx, http.MethodPost, "/auth/login", body, "", 30*time.Second)
	if err != nil {
		return "", err
	}
	var resp struct {
		Network struct {
			ByJWT string `json:"by_jwt"`
		} `json:"network"`
	}
	if err := json.Unmarshal(payload, &resp); err != nil {
		return "", err
	}
	if resp.Network.ByJWT == "" {
		return "", fmt.Errorf("by_jwt missing")
	}
	return resp.Network.ByJWT, nil
}

func (c *apiClient) balance(ctx context.Context, jwt string) (int64, int64, string, error) {
	payload, err := c.request(ctx, http.MethodGet, "/subscription/balance", nil, jwt, 30*time.Second)
	if err != nil {
		return 0, 0, "", err
	}
	var resp struct {
		StartBalance any `json:"start_balance_byte_count"`
		Balance      any `json:"balance_byte_count"`
		Active       []struct {
			EndTime string `json:"end_time"`
		} `json:"active_transfer_balances"`
	}
	if err := json.Unmarshal(payload, &resp); err != nil {
		return 0, 0, "", err
	}
	resets := make([]string, 0, len(resp.Active))
	for _, b := range resp.Active {
		resets = append(resets, b.EndTime)
	}
	reset := ""
	if len(resets) > 0 {
		reset = resets[0]
		for _, r := range resets[1:] {
			if r > reset {
				reset = r
			}
		}
	}
	return jsonInt64(resp.StartBalance), jsonInt64(resp.Balance), reset, nil
}

// jsonInt64 matches Python's int(value or 0) for the numbers and strings the
// balance endpoint returns.
func jsonInt64(v any) int64 {
	switch t := v.(type) {
	case nil:
		return 0
	case float64:
		return int64(t)
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(t), 10, 64)
		if err != nil {
			f, ferr := strconv.ParseFloat(strings.TrimSpace(t), 64)
			if ferr != nil {
				return 0
			}
			return int64(f)
		}
		return n
	case bool:
		if t {
			return 1
		}
		return 0
	}
	return 0
}

type location struct {
	LocationID  string
	Name        string
	CountryCode string
	Type        string
	Providers   int64
}

func (c *apiClient) locations(ctx context.Context, jwt string) ([]location, error) {
	payload, err := c.request(ctx, http.MethodGet, "/network/provider-locations", nil, jwt, 30*time.Second)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Locations []map[string]any `json:"locations"`
	}
	if err := json.Unmarshal(payload, &doc); err != nil {
		return nil, err
	}
	out := make([]location, 0, len(doc.Locations))
	for _, raw := range doc.Locations {
		name, ok := raw["name"].(string)
		if !ok {
			return nil, fmt.Errorf("location is missing name")
		}
		typ, ok := raw["location_type"].(string)
		if !ok {
			return nil, fmt.Errorf("location is missing location_type")
		}
		loc := location{Name: name, Type: typ}
		if v, ok := raw["location_id"].(string); ok {
			loc.LocationID = v
		}
		if v, ok := raw["country_code"].(string); ok {
			loc.CountryCode = v
		}
		if v, ok := raw["provider_count"].(float64); ok {
			loc.Providers = int64(v)
		}
		out = append(out, loc)
	}
	return out, nil
}

type rawProvider struct {
	ClientID string
	Tier     int
	BPS      int
	City     string
	Region   string
}

func (c *apiClient) findProviders(ctx context.Context, jwt, locationID string, count int,
	exclude []string) ([]rawProvider, error) {
	reqBody := map[string]any{
		"specs":              []map[string]string{{"location_id": locationID}},
		"count":              count,
		"exclude_client_ids": exclude,
	}
	body, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}
	payload, err := c.request(ctx, http.MethodPost, "/network/find-providers2", body, jwt, 60*time.Second)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Providers []struct {
			ClientID string  `json:"client_id"`
			Tier     float64 `json:"tier"`
			BPS      float64 `json:"estimated_bytes_per_second"`
			Location struct {
				City   string `json:"city"`
				Region string `json:"region"`
			} `json:"location"`
		} `json:"providers"`
	}
	if err := json.Unmarshal(payload, &doc); err != nil {
		return nil, err
	}
	out := make([]rawProvider, 0, len(doc.Providers))
	for _, p := range doc.Providers {
		if p.ClientID == "" {
			return nil, fmt.Errorf("provider is missing client_id")
		}
		out = append(out, rawProvider{
			ClientID: p.ClientID,
			Tier:     int(p.Tier),
			BPS:      int(p.BPS),
			City:     p.Location.City,
			Region:   p.Location.Region,
		})
	}
	return out, nil
}
