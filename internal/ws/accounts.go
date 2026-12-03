package ws

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// ingestInbox moves validated inbox JSON into accounts/, rejecting bad files
// as .bad. Returns how many moved.
func (s *Server) ingestInbox() int {
	_ = os.MkdirAll(s.opt.Inbox, 0o755)
	_ = os.MkdirAll(s.opt.AccDir, 0o755)
	entries, err := os.ReadDir(s.opt.Inbox)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		name := e.Name()
		if filepath.Ext(name) != ".json" {
			continue
		}
		src := filepath.Join(s.opt.Inbox, name)
		data, err := os.ReadFile(src)
		var a Account
		if err == nil {
			err = json.Unmarshal(data, &a)
		}
		if err == nil && (a.Username == "" || a.OvpnUser == "" || a.OvpnPass == "") {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			_ = os.Rename(src, src+".bad")
			continue
		}
		dst := filepath.Join(s.opt.AccDir, name)
		if err := os.Rename(src, dst); err != nil {
			continue
		}
		_ = os.Chmod(dst, 0o600)
		n++
	}
	return n
}

func loadAccounts(dir string) []Account {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".json" {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	out := make([]Account, 0, len(names))
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		var a Account
		if json.Unmarshal(data, &a) != nil ||
			a.Username == "" || a.OvpnUser == "" || a.OvpnPass == "" {
			continue
		}
		out = append(out, a)
	}
	return out
}

// probeQuota reconciles usage against the Windscribe API; 429/errors skip the
// cycle. Returns the reported quota when available.
func (s *Server) probeQuota(a Account) *QuotaReport {
	label := labelOf(a)
	s.mu.Lock()
	st := s.acctStateLocked(label)
	if time.Since(time.Unix(int64(st.ProbedAt), 0)) < s.opt.ProbeGap {
		s.mu.Unlock()
		return nil
	}
	st.ProbedAt = float64(time.Now().Unix())
	s.saveLocked()
	s.mu.Unlock()

	body, _ := json.Marshal(map[string]any{"username": label, "password": a.Password,
		"platform": "legacy-web", "session_type_id": 1})
	req, err := http.NewRequest(http.MethodPost, s.opt.WSAPI+"/Session", bytes.NewReader(body))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://windscribe.com")
	req.Header.Set("Referer", "https://windscribe.com/")
	req.Header.Set("authorization", "Bearer anonymous")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}
	var out struct {
		Data struct {
			TrafficUsed int64  `json:"traffic_used"`
			TrafficMax  int64  `json:"traffic_max"`
			LastReset   string `json:"last_reset"`
			Status      string `json:"status"`
		} `json:"data"`
	}
	if json.NewDecoder(resp.Body).Decode(&out) != nil {
		return nil
	}
	d := out.Data
	s.mu.Lock()
	defer s.mu.Unlock()
	st = s.acctStateLocked(label)
	st.Reported = &QuotaReport{Used: d.TrafficUsed, Max: d.TrafficMax,
		At: float64(time.Now().Unix()), Reset: d.LastReset, Status: d.Status}
	if d.TrafficMax > 0 && d.TrafficUsed >= d.TrafficMax {
		st.Exhausted = true
	}
	s.saveLocked()
	return st.Reported
}
