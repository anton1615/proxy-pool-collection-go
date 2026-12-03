// Package parity compares two HTTP surfaces over a route list, ignoring
// configured volatile JSON fields. It is the Go-side harness for shadow
// cutover (Python vs ppc on the same fixture).
package parity

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path"
	"reflect"
	"sort"
	"strings"
	"time"
)

// Case is one request both surfaces receive.
type Case struct {
	Method string
	Path   string
	Body   string
}

// Diff is one route that differs.
type Diff struct {
	Path string
	A    any
	B    any
}

// Options tunes the comparison.
type Options struct {
	Timeout time.Duration
	// Mask lists JSON key globs whose values are ignored (ports, timestamps…).
	Mask []string
	HTTP *http.Client
}

// Compare fetches every case from both bases and returns differences.
func Compare(ctx context.Context, baseA, baseB string, cases []Case, opt Options) ([]Diff, error) {
	if opt.Timeout == 0 {
		opt.Timeout = 15 * time.Second
	}
	if opt.HTTP == nil {
		opt.HTTP = &http.Client{Timeout: opt.Timeout}
	}
	var diffs []Diff
	for _, c := range cases {
		a, err := fetch(ctx, opt.HTTP, baseA, c)
		if err != nil {
			return diffs, fmt.Errorf("%s %s A: %w", c.Method, c.Path, err)
		}
		b, err := fetch(ctx, opt.HTTP, baseB, c)
		if err != nil {
			return diffs, fmt.Errorf("%s %s B: %w", c.Method, c.Path, err)
		}
		na := normalize(a, opt.Mask)
		nb := normalize(b, opt.Mask)
		if !reflect.DeepEqual(na, nb) {
			method := c.Method
			if method == "" {
				method = http.MethodGet
			}
			diffs = append(diffs, Diff{Path: method + " " + c.Path, A: na, B: nb})
		}
	}
	return diffs, nil
}

func fetch(ctx context.Context, hc *http.Client, base string, c Case) (map[string]any, error) {
	method := c.Method
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method,
		strings.TrimRight(base, "/")+c.Path, strings.NewReader(c.Body))
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	out := map[string]any{"status": resp.StatusCode,
		"content_type": strings.TrimSpace(resp.Header.Get("Content-Type"))}
	var decoded any
	if json.Unmarshal(body, &decoded) == nil {
		out["json"] = decoded
	} else {
		out["text"] = string(body)
	}
	return out, nil
}

func normalize(v any, masks []string) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if masked(k, masks) {
				out[k] = "<masked>"
				continue
			}
			out[k] = normalize(x[k], masks)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = normalize(x[i], masks)
		}
		return out
	default:
		return v
	}
}

func masked(key string, masks []string) bool {
	for _, m := range masks {
		if ok, _ := path.Match(m, key); ok {
			return true
		}
	}
	return false
}

// ParseCase reads "METHOD /path" (method optional, default GET).
func ParseCase(s string) (Case, error) {
	f := strings.Fields(s)
	switch len(f) {
	case 1:
		if !strings.HasPrefix(f[0], "/") {
			return Case{}, fmt.Errorf("case %q: path must start with /", s)
		}
		return Case{Method: http.MethodGet, Path: f[0]}, nil
	case 2:
		return Case{Method: strings.ToUpper(f[0]), Path: f[1]}, nil
	default:
		return Case{}, fmt.Errorf("case %q: want \"[METHOD] /path\"", s)
	}
}
