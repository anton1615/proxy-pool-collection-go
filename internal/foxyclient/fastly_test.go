package foxyclient

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func powTarget(base, suffix string) string {
	sum := sha256.Sum256([]byte(base + suffix))
	return hex.EncodeToString(sum[:])
}

func TestSolvePoWVectors(t *testing.T) {
	cases := []struct{ base, suffix string }{
		{"", "aa"},
		{"challenge-base", "Z9"},
		{"x", "0z"},
	}
	for _, tc := range cases {
		target := powTarget(tc.base, tc.suffix)
		got, ok := solvePoW(tc.base, target)
		if !ok {
			t.Fatalf("no solution for base %q target %s", tc.base, target)
		}
		if powTarget(tc.base, got) != target {
			t.Fatalf("base %q: suffix %q does not match target", tc.base, got)
		}
	}
	if _, ok := solvePoW("x", "zz"); ok {
		t.Fatal("expected no solution for non-hex target")
	}
	if _, ok := solvePoW("x", strings.Repeat("00", 31)); ok {
		t.Fatal("expected no solution for short target")
	}
}

func TestParseChallengeInit(t *testing.T) {
	script := `function init(ch, tok, next){};init([{"ty":"pow","data":{"base":"b","hash":"hh"}}], "tok-1", "next-1");`
	challenges, token, err := parseChallengeInit(script)
	if err != nil {
		t.Fatal(err)
	}
	if token != "tok-1" || len(challenges) != 1 || challenges[0].Ty != "pow" || challenges[0].Data.Base != "b" {
		t.Fatalf("unexpected parse: %+v %q", challenges, token)
	}
	if _, _, err := parseChallengeInit("nothing here"); err == nil {
		t.Fatal("expected error when init() is absent")
	}
}

// fastlyFixture serves a full challenge flow: page + script + PAT + post-back
// that installs a cookie the probe and retried request accept.
type fastlyFixture struct {
	server       *httptest.Server
	prefix       string
	powBase      string
	powSuffix    string
	solved       atomic.Bool
	postBackHits atomic.Int32
}

func newFastlyFixture(t *testing.T) *fastlyFixture {
	t.Helper()
	f := &fastlyFixture{prefix: "/_fs-ch-abc123", powBase: "challenge-base", powSuffix: "Z9"}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("_fs_ch"); err == nil && c.Value == "solved" {
			fmt.Fprint(w, "<html>real page</html>")
			return
		}
		fmt.Fprintf(w, `<html>Client Challenge <script src="%s/script.js"></script></html>`, f.prefix)
	})
	mux.HandleFunc(f.prefix+"/script.js", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("reload") != "true" {
			t.Errorf("script fetched without reload=true: %q", r.URL.RawQuery)
		}
		init := fmt.Sprintf(`init([{"ty":"pow","data":{"base":%q,"hash":%q,"hmac":"h","expires":"e"}},{"ty":"pat","data":{}}],"tok-1","next-1")`,
			f.powBase, powTarget(f.powBase, f.powSuffix))
		fmt.Fprintf(w, "/* client */\n%s;\n", init)
	})
	mux.HandleFunc(f.prefix+"/pat", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != "tok-1" {
			t.Errorf("bad PAT token: %q", r.URL.Query().Get("token"))
		}
		fmt.Fprint(w, `{"auth":"pat-auth"}`)
	})
	mux.HandleFunc(f.prefix+"/fst-post-back", func(w http.ResponseWriter, r *http.Request) {
		f.postBackHits.Add(1)
		var body struct {
			Token string           `json:"token"`
			Data  []map[string]any `json:"data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("post-back body: %v", err)
			http.Error(w, "bad", 400)
			return
		}
		if body.Token != "tok-1" || len(body.Data) != 2 {
			t.Errorf("unexpected post-back: %+v", body)
		}
		if body.Data[0]["answer"] != f.powSuffix {
			t.Errorf("pow answer = %v, want %q", body.Data[0]["answer"], f.powSuffix)
		}
		if body.Data[1]["auth"] != "pat-auth" {
			t.Errorf("pat auth = %v", body.Data[1]["auth"])
		}
		http.SetCookie(w, &http.Cookie{Name: "_fs_ch", Value: "solved", Path: "/"})
		f.solved.Store(true)
		fmt.Fprint(w, `{"status":"success"}`)
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func TestFastlySolveInstallsCookies(t *testing.T) {
	f := newFastlyFixture(t)
	cp, err := newControlPlane(Config{APITimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	cp.fastly.bases = []string{f.server.URL}
	trigger, _ := url.Parse(f.server.URL + "/whatever")
	if err := cp.fastly.Solve(context.Background(), trigger); err != nil {
		t.Fatal(err)
	}
	if !f.solved.Load() {
		t.Fatal("post-back was never reached")
	}
	u, _ := url.Parse(f.server.URL + "/")
	var found bool
	for _, c := range cp.jar.Cookies(u) {
		if c.Name == "_fs_ch" && c.Value == "solved" {
			found = true
		}
	}
	if !found {
		t.Fatalf("solved cookie not installed in main jar: %+v", cp.jar.Cookies(u))
	}
}

func TestControlPlaneSolves406AndRetries(t *testing.T) {
	f := newFastlyFixture(t)
	// Wrap the fixture: the Guardian token endpoint answers 406 until the
	// challenge cookie is present, then serves a proxy pass.
	payload := fmt.Sprintf(`{"sub":"u","exp":%d,"nbf":%d,"iat":%d}`,
		time.Now().Add(time.Hour).Unix(), time.Now().Add(-time.Minute).Unix(), time.Now().Add(-time.Minute).Unix())
	token := "h." + b64url([]byte(payload)) + ".sig"

	guardian := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/fpn/token" {
			http.NotFound(w, r)
			return
		}
		if c, err := r.Cookie("_fs_ch"); err != nil || c.Value != "solved" {
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		w.Header().Set("X-Quota-Limit", "100")
		w.Header().Set("X-Quota-Remaining", "99")
		fmt.Fprintf(w, `{"token":%q}`, token)
	}))
	defer guardian.Close()

	cp, err := newControlPlane(Config{APITimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	cp.fastly.bases = []string{f.server.URL}
	pass, err := cp.fetchProxyPass(context.Background(), guardian.URL, "access")
	if err != nil {
		t.Fatal(err)
	}
	if pass.RawToken != token || pass.QuotaMax != "100" {
		t.Fatalf("unexpected pass: %+v", pass)
	}
	if pass.Claims.Exp <= pass.Claims.Nbf {
		t.Fatalf("bad claims: %+v", pass.Claims)
	}
}

func b64url(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// Vector digests were produced independently by the Python solver algorithm
// (sha256(base+suffix) over the 62-character alphanumeric alphabet).
func TestSolvePoWPythonVectors(t *testing.T) {
	vectors := []struct{ base, target, want string }{
		{"", "43f02fcda5eca7b6d0d9c9b1fe1b75dfb5fca6b667b8fc5be65efb1804ba93c6", "Z9"},
		{"challenge-base", "b338c5d75054be2c1cb7d39642c279112bf4b0b3c590120a4751ae079084e5a7", "Z9"},
		{"Mozilla-Fastly", "2b493e45c7a92e189da22e486199988f392b0f08f5f6f7d653012de00c538a8e", "Z9"},
	}
	for _, v := range vectors {
		got, ok := solvePoW(v.base, v.target)
		if !ok || got != v.want {
			t.Fatalf("base %q: got (%q,%v), want %q", v.base, got, ok, v.want)
		}
	}
}

func TestFastlySolveMultiplePostBackRounds(t *testing.T) {
	const prefix = "/_fs-ch-rounds"
	base, suffix := "round-base", "aA"
	postBacks := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("_fs_ch"); err == nil && c.Value == "ready" {
			fmt.Fprint(w, "<html>real page</html>")
			return
		}
		fmt.Fprintf(w, `Client Challenge /_fs-ch-rounds/script.js`)
	})
	mux.HandleFunc(prefix+"/script.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `init([{"ty":"pow","data":{"base":%q,"hash":%q}}],"tok-1","next")`, base, powTarget(base, suffix))
	})
	mux.HandleFunc(prefix+"/fst-post-back", func(w http.ResponseWriter, r *http.Request) {
		postBacks++
		var body struct {
			Token string `json:"token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch postBacks {
		case 1:
			if body.Token != "tok-1" {
				t.Errorf("round 1 token = %q", body.Token)
			}
			fmt.Fprint(w, `{"ch":[{"ty":"clientmetrics","data":{}}],"tok":"tok-2"}`)
		case 2:
			if body.Token != "tok-2" {
				t.Errorf("round 2 token = %q", body.Token)
			}
			http.SetCookie(w, &http.Cookie{Name: "_fs_ch", Value: "ready", Path: "/"})
			fmt.Fprint(w, `{"status":"success"}`)
		default:
			t.Errorf("unexpected extra post-back %d", postBacks)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cp, err := newControlPlane(Config{APITimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	cp.fastly.bases = []string{srv.URL}
	if err := cp.fastly.Solve(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if postBacks != 2 {
		t.Fatalf("post-backs = %d, want 2", postBacks)
	}
}
