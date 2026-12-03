package vghub

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

// PublishFiles is the frozen KV key -> local publish filename mapping.
var PublishFiles = []struct {
	key  string
	file string
}{
	{"hub:nodes", "hub-nodes.json"},
	{"hub:stats", "hub-stats.json"},
	{"hub:quality", "hub-quality.json"},
	{"hub:gpcfg", "hub-gpcfg.json"},
}

// readCFEnvText reads the token file, falling back to passwordless `sudo -n cat`
// for a root-only file (the hub service runs as ubuntu).
func (c Config) readCFEnvText() (string, error) {
	data, err := os.ReadFile(c.CFEnvPath)
	if err == nil {
		return string(data), nil
	}
	if os.IsNotExist(err) {
		return "", nil
	}
	if !os.IsPermission(err) {
		c.log("WARN cannot read %s: %s", c.CFEnvPath, err)
		return "", nil
	}
	cmd := exec.Command("sudo", "-n", "cat", c.CFEnvPath)
	out, cmdErr := cmd.Output()
	if cmdErr != nil {
		c.log("WARN cannot read %s (sudo: %s)", c.CFEnvPath, cmdErr)
		return "", nil
	}
	return string(out), nil
}

// LoadCFToken extracts CF_API_TOKEN from the env file; "" means no push.
func (c Config) LoadCFToken() string {
	text, err := c.readCFEnvText()
	if err != nil || text == "" {
		return ""
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "CF_API_TOKEN=") {
			tok := strings.SplitN(line, "=", 2)[1]
			return strings.Trim(strings.TrimSpace(tok), `"'`)
		}
	}
	return ""
}

func (c Config) cfKeysURL() string {
	// NOTE: the KV keys endpoint rejects limit < 10 (CF error 10028).
	return fmt.Sprintf("%s/accounts/%s/storage/kv/namespaces/%s/keys?limit=10",
		c.CFAPIBase, c.CFAccountID, c.CFNamespaceID)
}

func (c Config) cfValueURL(key string) string {
	return fmt.Sprintf("%s/accounts/%s/storage/kv/namespaces/%s/values/%s",
		c.CFAPIBase, c.CFAccountID, c.CFNamespaceID, url.QueryEscape(key))
}

func (c Config) cfRequest(method, target, token string, body []byte, timeout time.Duration) (int, []byte, error) {
	var reader io.Reader
	if body != nil {
		reader = strings.NewReader(string(body))
	}
	req, err := http.NewRequest(method, target, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", c.UA)
	if body != nil {
		req.Header.Set("Content-Type", "text/plain")
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, data, nil
}

// VerifyCFToken does the lightweight GET /keys?limit=10 check.
func (c Config) VerifyCFToken(token string) (bool, string) {
	status, _, err := c.cfRequest(http.MethodGet, c.cfKeysURL(), token, nil, 20*time.Second)
	if err != nil {
		return false, fmt.Sprintf("%T: %s", err, err)
	}
	return status == 200, fmt.Sprintf("HTTP %d", status)
}

// PushKV uploads the publish payloads to Cloudflare KV (4 keys, <=3 tries each).
// A missing cf.env is a clean no-op, never an error.
func (c Config) PushKV(dryRun bool) map[string]any {
	result := map[string]any{"ok": false, "pushed": []string{}}
	token := c.LoadCFToken()
	if token == "" {
		c.log("publish: %s missing or unreadable -> SKIP Cloudflare KV push (local files written only)", c.CFEnvPath)
		result["skipped"] = "no cf.env"
		return result
	}
	ok, msg := c.VerifyCFToken(token)
	if !ok {
		c.log("publish: CF token verification failed (%s) -> SKIP KV push", msg)
		result["error"] = msg
		return result
	}
	c.log("publish: CF token verified")
	pushed := make([]string, 0, len(PublishFiles))
	for _, item := range PublishFiles {
		path := item.file
		if !strings.Contains(path, "/") {
			path = c.PublishDir + "/" + item.file
		}
		data, err := os.ReadFile(path)
		if err != nil {
			c.log("publish: %s absent -> skip key %s", path, item.key)
			continue
		}
		if len(data) > c.KVMaxBytes {
			c.log("publish: %s is %d bytes > KV limit %d -> skip", item.key, len(data), c.KVMaxBytes)
			continue
		}
		if dryRun {
			c.log("publish[dry-run]: would PUT %s (%d bytes)", item.key, len(data))
			pushed = append(pushed, item.key)
			continue
		}
		target := c.cfValueURL(item.key)
		var lastError string
		for attempt := 1; attempt <= 3; attempt++ {
			status, _, err := c.cfRequest(http.MethodPut, target, token, data, 30*time.Second)
			if err == nil && status == 200 {
				c.log("publish: PUT %s ok (%d bytes)", item.key, len(data))
				pushed = append(pushed, item.key)
				lastError = ""
				break
			}
			if err != nil {
				lastError = fmt.Sprintf("%T: %s", err, err)
			} else {
				lastError = fmt.Sprintf("HTTP %d", status)
			}
			time.Sleep(time.Duration(1500*attempt) * time.Millisecond)
		}
		if lastError != "" {
			c.log("publish: PUT %s FAILED after 3 tries: %s", item.key, lastError)
		}
	}
	result["ok"] = true
	result["pushed"] = pushed
	return result
}

// VerifyTokenCmd is the --verify-token entry point.
func (c Config) VerifyTokenCmd() int {
	token := c.LoadCFToken()
	if token == "" {
		c.log("verify-token: %s missing -> nothing to verify", c.CFEnvPath)
		return 1
	}
	ok, msg := c.VerifyCFToken(token)
	verdict := "FAILED"
	if ok {
		verdict = "OK"
	}
	c.log("verify-token: %s (%s)", verdict, msg)
	if ok {
		return 0
	}
	return 1
}
