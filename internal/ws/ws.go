// Package ws is the Windscribe free-node pool: one stable public port per
// client, an OpenVPN tunnel per slot, and account batches rotated on quota.
// Ported from windscribe-host-webui/wspool.py (live wspool-host.py).
package ws

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Options mirrors the Python env knobs.
type Options struct {
	Base       string
	StatePath  string
	Inbox      string
	AccDir     string
	Serverlist string
	Template   string
	LogDir     string
	ConfDir    string
	FrontBase  int
	InnerBase  int
	APIPort    int
	BindHost   string
	PublicHost string
	UIToken    string
	WSAPI      string
	WSPort     int
	WSProto    string
	OpenVPN    string
	APIPerNode int
	Poll       time.Duration
	QuotaSoft  float64
	QuotaProbe float64
	ProbeGap   time.Duration
	KillResp   time.Duration
	KillReq    time.Duration
	SlotOffset int
	TunBase    int
	IdleTTL    time.Duration
	// StartTunnel is a test seam; nil runs the real OpenVPN + inner SOCKS.
	StartTunnel func(*Tunnel) bool
}

// DefaultOptions resolves env and defaults exactly like the Python module.
func DefaultOptions() Options {
	base, _ := os.Getwd()
	opt := Options{
		Base: base, FrontBase: 23000, InnerBase: 33000, APIPort: 8094,
		WSAPI: "https://api.windscribe.com", WSPort: 443, WSProto: "udp",
		APIPerNode: 3, Poll: 120 * time.Second, QuotaSoft: 0.92, QuotaProbe: 0.75,
		ProbeGap: 600 * time.Second, KillResp: 15 * time.Second, KillReq: 30 * time.Second,
		IdleTTL: 20 * time.Minute,
	}
	opt.TunBase = 200
	opt.StatePath = filepath.Join(base, "state.json")
	opt.Inbox = filepath.Join(base, "inbox")
	opt.AccDir = filepath.Join(base, "accounts")
	opt.Serverlist = filepath.Join(base, "serverlist.json")
	opt.Template = filepath.Join(base, "template.udp")
	opt.LogDir = filepath.Join(base, "logs")
	opt.ConfDir = filepath.Join(base, "conf")
	opt.BindHost = defaultBindHost()
	opt.OpenVPN = findOpenVPN()
	if v := os.Getenv("BIND_HOST"); v != "" {
		opt.BindHost = v
	}
	opt.PublicHost = os.Getenv("PUBLIC_HOST")
	opt.UIToken = uiToken(base)
	if v := os.Getenv("FRONT_BASE"); v != "" {
		opt.FrontBase = atoi(v, opt.FrontBase)
	}
	if v := os.Getenv("INNER_BASE"); v != "" {
		opt.InnerBase = atoi(v, opt.InnerBase)
	}
	if v := os.Getenv("API_PORT"); v != "" {
		opt.APIPort = atoi(v, opt.APIPort)
	}
	if v := os.Getenv("WS_PORT"); v != "" {
		opt.WSPort = atoi(v, opt.WSPort)
	}
	if v := os.Getenv("WS_PROTO"); v != "" {
		opt.WSProto = v
	}
	if v := os.Getenv("ACCOUNTS_PER_NODE"); v != "" {
		opt.APIPerNode = atoi(v, opt.APIPerNode)
	}
	if v := os.Getenv("POLL"); v != "" {
		opt.Poll = time.Duration(atoi(v, 120)) * time.Second
	}
	if v := os.Getenv("QUOTA_SOFT"); v != "" {
		opt.QuotaSoft = atof(v, opt.QuotaSoft)
	}
	if v := os.Getenv("QUOTA_PROBE_AT"); v != "" {
		opt.QuotaProbe = atof(v, opt.QuotaProbe)
	}
	if v := os.Getenv("PROBE_GAP"); v != "" {
		opt.ProbeGap = time.Duration(atoi(v, 600)) * time.Second
	}
	if v := os.Getenv("KILL_RESP_GRACE"); v != "" {
		opt.KillResp = time.Duration(atof(v, 15) * float64(time.Second))
	}
	if v := os.Getenv("KILL_REQ_GRACE"); v != "" {
		opt.KillReq = time.Duration(atof(v, 30) * float64(time.Second))
	}
	if v := os.Getenv("IDLE_TTL"); v != "" {
		opt.IdleTTL = time.Duration(atoi(v, 1200)) * time.Second
	}
	return opt
}

func atoi(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return def
}

func atof(s string, def float64) float64 {
	if n, err := strconv.ParseFloat(s, 64); err == nil {
		return n
	}
	return def
}

func uiToken(base string) string {
	if v := os.Getenv("UI_TOKEN"); v != "" {
		return v
	}
	data, err := os.ReadFile(filepath.Join(base, "uitoken"))
	return strings.TrimSpace(string(data)) + emptyIf(err)
}

func emptyIf(err error) string {
	if err != nil {
		return ""
	}
	return ""
}

func defaultBindHost() string {
	out, err := exec.Command("ip", "-4", "addr", "show", "tailscale0").Output()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "inet ") {
				return strings.Split(strings.Fields(line)[1], "/")[0]
			}
		}
	}
	return "127.0.0.1"
}

func findOpenVPN() string {
	if p, err := exec.LookPath("openvpn"); err == nil {
		return p
	}
	return "/usr/sbin/openvpn"
}

// QuotaReport is the last API-side quota reconciliation.
type QuotaReport struct {
	Used   int64   `json:"used"`
	Max    int64   `json:"max"`
	At     float64 `json:"at"`
	Reset  string  `json:"reset"`
	Status string  `json:"status"`
}

// AccountState is the persisted per-label state.
type AccountState struct {
	UsedBytes int64        `json:"used_bytes"`
	Month     string       `json:"month"`
	Bad       bool         `json:"bad"`
	Exhausted bool         `json:"exhausted"`
	Reported  *QuotaReport `json:"reported"`
	ProbedAt  float64      `json:"probed_at"`
	LastError string       `json:"last_error,omitempty"`
	UpdatedAt float64      `json:"updated_at,omitempty"`
	Fails     int          `json:"fails,omitempty"`
}

// SlotMeta records one tunnel slot.
type SlotMeta struct {
	Slot      int    `json:"slot"`
	Cred      string `json:"cred"`
	Dev       string `json:"dev"`
	InnerPort int    `json:"inner_port"`
	NodeIP    string `json:"node_ip"`
}

// NodeMeta is one public node (one uid = one stable port).
type NodeMeta struct {
	UID         string              `json:"uid"`
	PrimarySlot int                 `json:"primary_slot"`
	PublicPort  int                 `json:"public_port"`
	Slots       map[string]SlotMeta `json:"slots"`
	CreatedAt   float64             `json:"created_at"`
	Cred        string              `json:"cred,omitempty"`
	NodeIP      string              `json:"node_ip,omitempty"`
	Node        string              `json:"node,omitempty"`
	Country     string              `json:"country,omitempty"`
	Batch       []string            `json:"batch,omitempty"`
	Restore     bool                `json:"_restore,omitempty"`
}

// RotateState is the non-repeating shuffle for /rotate.
type RotateState struct {
	Order     []string `json:"order"`
	Pos       int      `json:"pos"`
	Size      int      `json:"size"`
	UpdatedAt float64  `json:"updated_at"`
}

type state struct {
	Nodes    map[string]*NodeMeta     `json:"nodes"`
	NextSlot int                      `json:"next_slot"`
	Accts    map[string]*AccountState `json:"accts"`
	Rotate   map[string]*RotateState  `json:"rotate"`
}

// Account is one inbox JSON file.
type Account struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	OvpnUser   string `json:"ovpn_user"`
	OvpnPass   string `json:"ovpn_pass"`
	TrafficMax int64  `json:"traffic_max"`
	NodeIP     string `json:"node_ip"`
	Node       string `json:"node"`
	Datacenter string `json:"datacenter"`
}

// Server is the running pool.
type Server struct {
	opt   Options
	mu    sync.Mutex
	st    state
	nodes map[string]*runtimeNode
}

type runtimeNode struct {
	relay    *Relay
	cur      *Tunnel
	draining []*Tunnel
	// parked is an idle tunnel stopped on purpose; the next connection
	// restarts it in slot. wake serializes those restarts. Every field is
	// guarded by Server.mu.
	parked bool
	slot   int
	wake   sync.Mutex
}

// New loads state; callers run Serve to bind.
func New(opt Options) (*Server, error) {
	if opt.Base == "" {
		opt = DefaultOptions()
	}
	s := &Server{opt: opt, nodes: map[string]*runtimeNode{},
		st: state{Nodes: map[string]*NodeMeta{}, Accts: map[string]*AccountState{},
			Rotate: map[string]*RotateState{}}}
	if err := s.loadState(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) loadState() error {
	data, err := os.ReadFile(s.opt.StatePath)
	if err != nil {
		return nil // fresh pool
	}
	var st state
	if err := json.Unmarshal(data, &st); err != nil {
		return fmt.Errorf("state: %w", err)
	}
	if st.Nodes == nil {
		st.Nodes = map[string]*NodeMeta{}
	}
	if st.Accts == nil {
		st.Accts = map[string]*AccountState{}
	}
	if st.Rotate == nil {
		st.Rotate = map[string]*RotateState{}
	}
	s.st = st
	return nil
}

// saveLocked writes state atomically; caller holds mu.
func (s *Server) saveLocked() {
	data, err := json.MarshalIndent(s.st, "", " ")
	if err != nil {
		return
	}
	tmp := s.opt.StatePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return
	}
	_ = os.Rename(tmp, s.opt.StatePath)
}

func monthKey() string { return time.Now().UTC().Format("2006-01") }

func tunName(base, slot int) string { return "tun" + strconv.Itoa(base+slot) }

func labelOf(a Account) string { return a.Username }

// acctStateLocked returns the persisted state for label, creating defaults.
func (s *Server) acctStateLocked(label string) *AccountState {
	st := s.st.Accts[label]
	if st == nil {
		st = &AccountState{}
	}
	st.Month = monthKeyOr(st.Month)
	s.st.Accts[label] = st
	return st
}

func monthKeyOr(m string) string {
	if m == "" {
		return monthKey()
	}
	return m
}

// rollMonthLocked zeroes local usage across month boundaries, clearing
// exhausted as the free allowance resets.
func (s *Server) rollMonthLocked() {
	cur := monthKey()
	dirty := false
	for _, st := range s.st.Accts {
		if st.Month != cur {
			st.Month = cur
			st.UsedBytes = 0
			st.Reported = nil
			st.Exhausted = false
			dirty = true
		}
	}
	if dirty {
		s.saveLocked()
	}
}

func (s *Server) allocSlotLocked() int {
	idx := s.st.NextSlot
	s.st.NextSlot = idx + 1
	s.saveLocked()
	return idx + s.opt.SlotOffset
}

// liveSlotsLocked lists slots still recorded in state (retired ones too).
func (s *Server) liveSlotsLocked() [][2]string {
	var out [][2]string
	for _, node := range s.st.Nodes {
		for _, slot := range node.Slots {
			if slot.Cred != "" && slot.Dev != "" {
				out = append(out, [2]string{slot.Cred, slot.Dev})
			}
		}
	}
	return out
}

// inUseLabels counts accounts with a live or draining tunnel.
func (s *Server) inUseLabelsLocked() map[string]int {
	counts := map[string]int{}
	for _, n := range s.nodes {
		if n.cur != nil && n.cur.Up() {
			counts[n.cur.Label]++
		}
		for _, old := range n.draining {
			if old.Up() {
				counts[old.Label]++
			}
		}
	}
	return counts
}

func (s *Server) devBytes(dev string) (rx, tx int64) {
	out, err := exec.Command("ip", "-s", "link", "show", "dev", dev).Output()
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) >= 4 && isDigits(f[0]) {
			rx, _ = strconv.ParseInt(f[0], 10, 64)
			tx, _ = strconv.ParseInt(f[2], 10, 64)
		}
	}
	return rx, tx
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// acctUsedLocked adds tunnel interface counters to the settled total.
func (s *Server) acctUsedLocked(label string) int64 {
	st := s.acctStateLocked(label)
	total := st.UsedBytes
	for _, pair := range s.liveSlotsLocked() {
		if pair[0] == label {
			rx, tx := s.devBytes(pair[1])
			total += rx + tx
		}
	}
	return total
}

func (s *Server) acctLimitLocked(a Account) int64 {
	st := s.acctStateLocked(labelOf(a))
	if st.Reported != nil && st.Reported.Max > 0 {
		return st.Reported.Max
	}
	if a.TrafficMax > 0 {
		return a.TrafficMax
	}
	return 2 * 1024 * 1024 * 1024
}

func (s *Server) acctAvailableLocked(label string) bool {
	st := s.acctStateLocked(label)
	return !st.Bad && !st.Exhausted
}

// settleSlotLocked folds a slot's interface counters into the account usage
// and drops the slot.
func (s *Server) settleSlotLocked(meta *NodeMeta, slotKey string) {
	slot, ok := meta.Slots[slotKey]
	if !ok {
		return
	}
	delete(meta.Slots, slotKey)
	if slot.Cred != "" && slot.Dev != "" {
		rx, tx := s.devBytes(slot.Dev)
		st := s.acctStateLocked(slot.Cred)
		st.UsedBytes += rx + tx
	}
	s.saveLocked()
}

func (s *Server) otherBatchLabelsLocked(uid string) map[string]bool {
	out := map[string]bool{}
	for u, meta := range s.st.Nodes {
		if u == uid {
			continue
		}
		for _, l := range meta.Batch {
			if l != "" {
				out[l] = true
			}
		}
	}
	return out
}

// refillBatchLocked tops a node batch up, preferring accounts no other node
// holds and that are idle.
func (s *Server) refillBatchLocked(meta *NodeMeta, n int) []string {
	have := map[string]bool{}
	for _, l := range meta.Batch {
		have[l] = true
	}
	others := s.otherBatchLabelsLocked(meta.UID)
	used := s.inUseLabelsLocked()
	var cands []Account
	for _, a := range loadAccounts(s.opt.AccDir) {
		if !have[labelOf(a)] && s.acctAvailableLocked(labelOf(a)) {
			cands = append(cands, a)
		}
	}
	sort.SliceStable(cands, func(i, j int) bool {
		ui, uj := used[labelOf(cands[i])] > 0, used[labelOf(cands[j])] > 0
		if ui != uj {
			return !ui
		}
		return !others[labelOf(cands[i])] && others[labelOf(cands[j])]
	})
	for _, a := range cands {
		have[labelOf(a)] = true
		if len(have) >= n {
			// Batch full, but provision still needs one idle account.
			if anyIdle(have, used) || !anyIdleSet(cands, used) {
				break
			}
		}
	}
	meta.Batch = make([]string, 0, len(have))
	for _, a := range loadAccounts(s.opt.AccDir) {
		if have[labelOf(a)] {
			meta.Batch = append(meta.Batch, labelOf(a))
			delete(have, labelOf(a))
		}
	}
	for l := range have {
		meta.Batch = append(meta.Batch, l)
	}
	return meta.Batch
}

func anyIdle(have map[string]bool, used map[string]int) bool {
	for l := range have {
		if used[l] == 0 {
			return true
		}
	}
	return false
}

func anyIdleSet(cands []Account, used map[string]int) bool {
	for _, a := range cands {
		if used[labelOf(a)] == 0 {
			return true
		}
	}
	return false
}

func (s *Server) markLocked(label string, bad, exhausted *bool, errMsg string) {
	st := s.acctStateLocked(label)
	if bad != nil {
		st.Bad = *bad
		if *bad {
			st.Fails++
		} else {
			st.Fails = 0
		}
	}
	if exhausted != nil {
		st.Exhausted = *exhausted
	}
	if errMsg != "" {
		if len(errMsg) > 200 {
			errMsg = errMsg[:200]
		}
		st.LastError = errMsg
	}
	st.UpdatedAt = float64(time.Now().UnixNano()) / 1e9
	s.saveLocked()
}

// pickAccountLocked returns an available, idle account not in exclude.
func (s *Server) pickAccountLocked(exclude map[string]bool) *Account {
	used := s.inUseLabelsLocked()
	for _, a := range loadAccounts(s.opt.AccDir) {
		label := labelOf(a)
		if exclude[label] || used[label] > 0 || !s.acctAvailableLocked(label) {
			continue
		}
		return &a
	}
	return nil
}

func randInt(n int) int {
	if n <= 1 {
		return 0
	}
	return int(time.Now().UnixNano() % int64(n))
}

func randShuffle(a []string) {
	for i := len(a) - 1; i > 0; i-- {
		j := randInt(i + 1)
		a[i], a[j] = a[j], a[i]
	}
}
