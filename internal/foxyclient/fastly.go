package foxyclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

const (
	fxaAPIHost  = "https://api.accounts.firefox.com"
	fxaSiteURL  = "https://accounts.firefox.com"
	fastlyUA    = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"
	maxPostBack = 3
	powAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

var (
	challengePrefixRE = regexp.MustCompile(`/_fs-ch-[A-Za-z0-9]+`)
	initCallRE        = regexp.MustCompile(`init\((\[[^\]]*\]),\s*"([^"]+)",\s*"([^"]+)"`)
)

type challengeData struct {
	Base    string `json:"base"`
	Hash    string `json:"hash"`
	Hmac    string `json:"hmac"`
	Expires string `json:"expires"`
}

type fastlyChallenge struct {
	Ty   string        `json:"ty"`
	Data challengeData `json:"data"`
}

type postBackResponse struct {
	Status string            `json:"status"`
	Ch     []json.RawMessage `json:"ch"`
	Tok    string            `json:"tok"`
}

// fastlySolver solves Fastly's JavaScript "Client Challenge" against one of
// the candidate origins. Whole solve flows are serialized because concurrent
// solves would race on the shared main cookie jar.
type fastlySolver struct {
	client *http.Client
	jar    http.CookieJar
	bases  []string
	mu     sync.Mutex
}

// installJar is only used by tests that need to inspect issued cookies.
func (s *fastlySolver) solverClient() (*http.Client, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: s.client.Transport, Jar: jar, Timeout: s.client.Timeout}, nil
}

func (s *fastlySolver) Solve(ctx context.Context, trigger *url.URL) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	bases := append([]string(nil), s.bases...)
	if trigger != nil && trigger.Host != "" {
		origin := trigger.Scheme + "://" + trigger.Host
		if !containsString(bases, origin) {
			bases = append(bases, origin)
		}
	}
	var lastErr error
	for _, base := range bases {
		err := s.solveOnHost(ctx, base)
		if err == nil {
			return nil
		}
		if _, ok := err.(*noChallengePage); ok {
			continue
		}
		lastErr = err
	}
	if lastErr != nil {
		return lastErr
	}
	return &FastlyError{Msg: "host did not serve a Fastly challenge page"}
}

type noChallengePage struct{}

func (e *noChallengePage) Error() string { return "no fastly challenge page" }

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func (s *fastlySolver) solveOnHost(ctx context.Context, base string) error {
	solver, err := s.solverClient()
	if err != nil {
		return err
	}
	pageURL := strings.TrimRight(base, "/") + "/"
	page, err := fetchText(ctx, solver, pageURL)
	if err != nil {
		return err
	}
	if !strings.Contains(page, "/_fs-ch-") || !strings.Contains(page, "Client Challenge") {
		return &noChallengePage{}
	}
	prefixMatch := challengePrefixRE.FindString(page)
	if prefixMatch == "" {
		return &FastlyError{Msg: fmt.Sprintf("challenge asset prefix not found on %s", base)}
	}
	prefixURL := strings.TrimRight(base, "/") + prefixMatch

	script, err := fetchText(ctx, solver, prefixURL+"/script.js?reload=true")
	if err != nil {
		return err
	}
	challenges, token, err := parseChallengeInit(script)
	if err != nil {
		return err
	}

	for range maxPostBack {
		answers := make([]map[string]any, 0, len(challenges))
		for _, ch := range challenges {
			answer, err := answerChallenge(ctx, solver, prefixURL, token, ch)
			if err != nil {
				return err
			}
			answers = append(answers, answer)
		}
		body, err := json.Marshal(map[string]any{"token": token, "data": answers})
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, prefixURL+"/fst-post-back", bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", fastlyUA)
		req.Header.Set("Origin", baseOrigin(prefixURL))
		resp, err := solver.Do(req)
		if err != nil {
			return err
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if readErr != nil {
			return readErr
		}
		if resp.StatusCode != http.StatusOK {
			return &FastlyError{Msg: fmt.Sprintf("challenge post-back returned HTTP %d", resp.StatusCode)}
		}
		var parsed postBackResponse
		if err := json.Unmarshal(data, &parsed); err != nil {
			return &FastlyError{Msg: fmt.Sprintf("could not parse post-back response: %v", err)}
		}
		if parsed.Status == "success" {
			// Probe before installing the cookie: with rotating-exit proxies
			// the cookie may be bound to an IP the retried API call will not
			// reuse, and the probe catches that immediately.
			_, stillChallenged, err := fetchChallengePage(ctx, solver, pageURL)
			if err != nil {
				return err
			}
			if stillChallenged {
				return &FastlyError{Msg: "challenge cookie not accepted on this exit IP"}
			}
			return s.installCookies(solver, base, basesOrDefault(s.bases, base))
		}
		if len(parsed.Ch) == 0 || parsed.Tok == "" {
			return &FastlyError{Msg: fmt.Sprintf("unexpected post-back response: %s", string(data))}
		}
		next := make([]fastlyChallenge, 0, len(parsed.Ch))
		for _, raw := range parsed.Ch {
			var ch fastlyChallenge
			if err := json.Unmarshal(raw, &ch); err != nil {
				return &FastlyError{Msg: fmt.Sprintf("could not parse next challenge: %v", err)}
			}
			next = append(next, ch)
		}
		challenges, token = next, parsed.Tok
	}
	return &FastlyError{Msg: fmt.Sprintf("Fastly challenge did not complete within %d rounds", maxPostBack)}
}

func basesOrDefault(list []string, extra string) []string {
	out := append([]string(nil), list...)
	if !containsString(out, extra) {
		out = append(out, extra)
	}
	return out
}

func (s *fastlySolver) installCookies(solver *http.Client, base string, hosts []string) error {
	origins := append([]string(nil), hosts...)
	if !containsString(origins, base) {
		origins = append(origins, base)
	}
	origins = append(origins, "https://firefox.com")
	var cookies []*http.Cookie
	for _, origin := range origins {
		u, err := url.Parse(origin)
		if err != nil {
			continue
		}
		found := solver.Jar.Cookies(u)
		if len(found) > 0 {
			cookies = found
			break
		}
	}
	if len(cookies) == 0 {
		return &FastlyError{Msg: "challenge completed but no cookies were issued"}
	}
	domainCookies := make([]*http.Cookie, 0, len(cookies))
	for _, c := range cookies {
		dc := *c
		dc.Domain = "firefox.com"
		dc.Path = "/"
		domainCookies = append(domainCookies, &dc)
	}
	for _, origin := range origins {
		u, err := url.Parse(origin)
		if err != nil {
			continue
		}
		s.jar.SetCookies(u, cookies)
		s.jar.SetCookies(u, domainCookies)
	}
	return nil
}

func baseOrigin(prefix string) string {
	idx := strings.Index(prefix, "/_fs-ch-")
	if idx > 0 {
		return prefix[:idx]
	}
	return prefix
}

func parseChallengeInit(script string) ([]fastlyChallenge, string, error) {
	matches := initCallRE.FindAllStringSubmatch(script, -1)
	if len(matches) == 0 {
		return nil, "", &FastlyError{Msg: "challenge init() call not found in script"}
	}
	m := matches[len(matches)-1]
	var challenges []fastlyChallenge
	if err := json.Unmarshal([]byte(m[1]), &challenges); err != nil {
		return nil, "", &FastlyError{Msg: fmt.Sprintf("could not parse challenge list: %v", err)}
	}
	if len(challenges) == 0 {
		return nil, "", &FastlyError{Msg: "empty challenge list"}
	}
	return challenges, m[2], nil
}

// solvePoW brute-forces the fixed 2-character alphanumeric suffix such that
// sha256(base+suffix) equals the target digest.
func solvePoW(base, targetHex string) (string, bool) {
	target, err := hex.DecodeString(targetHex)
	if err != nil || len(target) != sha256.Size {
		return "", false
	}
	for i := range len(powAlphabet) {
		for j := range len(powAlphabet) {
			suffix := string([]byte{powAlphabet[i], powAlphabet[j]})
			sum := sha256.Sum256([]byte(base + suffix))
			if bytes.Equal(sum[:], target) {
				return suffix, true
			}
		}
	}
	return "", false
}

func answerChallenge(ctx context.Context, solver *http.Client, prefixURL, token string, ch fastlyChallenge) (map[string]any, error) {
	switch ch.Ty {
	case "pow":
		answer, ok := solvePoW(ch.Data.Base, ch.Data.Hash)
		if !ok {
			return nil, &FastlyError{Msg: fmt.Sprintf("no proof-of-work solution found for base %q", ch.Data.Base)}
		}
		return map[string]any{
			"ty":      "pow",
			"base":    ch.Data.Base,
			"answer":  answer,
			"hmac":    ch.Data.Hmac,
			"expires": ch.Data.Expires,
		}, nil
	case "pat":
		auth, err := fetchPAT(ctx, solver, prefixURL, token)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ty": "pat", "auth": auth}, nil
	case "clientmetrics":
		return map[string]any{
			"ty":        "clientmetrics",
			"webdriver": false,
			"bot_detection_result": map[string]any{
				"bot_detected": false,
				"bot_kind":     nil,
			},
			"browser_metrics":  map[string]any{"client_data": "{}", "error_trace": nil},
			"detector_results": map[string]any{},
			"v":                2,
		}, nil
	default:
		return nil, &FastlyError{Msg: fmt.Sprintf("unsupported Fastly challenge type %q (captcha cannot be solved automatically)", ch.Ty)}
	}
}

// fetchPAT posts for a Private Access Token. A 400/401 means the client
// cannot mint one, so an empty auth value makes the server fall back to
// solvable challenges, matching the Python client.
func fetchPAT(ctx context.Context, solver *http.Client, prefixURL, token string) (string, error) {
	patURL := prefixURL + "/pat?token=" + url.QueryEscape(token)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, patURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "text/plain")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", fastlyUA)
	req.Header.Set("Origin", baseOrigin(prefixURL))
	resp, err := solver.Do(req)
	if err != nil {
		return "", err
	}
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if readErr != nil {
		return "", readErr
	}
	if resp.StatusCode == 400 || resp.StatusCode == 401 {
		return "", nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", &FastlyError{Msg: fmt.Sprintf("PAT request returned HTTP %d", resp.StatusCode)}
	}
	var parsed struct {
		Auth string `json:"auth"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return "", &FastlyError{Msg: fmt.Sprintf("could not parse PAT response: %v", err)}
	}
	if parsed.Auth == "" {
		return "", &FastlyError{Msg: "empty PAT auth token"}
	}
	return parsed.Auth, nil
}

func fetchText(ctx context.Context, client *http.Client, rawURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", fastlyUA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", &FastlyError{Msg: fmt.Sprintf("GET %s returned HTTP %d", rawURL, resp.StatusCode)}
	}
	return string(data), nil
}

func fetchChallengePage(ctx context.Context, client *http.Client, pageURL string) (string, bool, error) {
	body, err := fetchText(ctx, client, pageURL)
	if err != nil {
		return "", false, err
	}
	isChallenge := strings.Contains(body, "/_fs-ch-") && strings.Contains(body, "Client Challenge")
	return body, isChallenge, nil
}
