package vghub

import (
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DataFields is the per-field merge surface, in Python's order.
var DataFields = []string{
	"ip", "tcp_port", "udp_port", "country", "country_long", "city",
	"operator", "sessions", "total_users", "uptime_days", "speed_mbps", "score",
}

// Defaults holds build_node's per-field defaults.
var fieldDefaults = map[string]any{
	"ip": "", "tcp_port": int64(0), "udp_port": int64(0), "country": "",
	"country_long": "", "city": "", "operator": "", "sessions": int64(0),
	"total_users": int64(0), "uptime_days": int64(0), "speed_mbps": float64(0),
	"score": float64(0),
}

// Node is one store row, mirroring the Python dict (dynamic daemon columns).
type Node map[string]any

// Source order and priorities are the frozen publish contract.
var (
	SourceOrder  = []string{"vpngate_official", "vpngate_csv", "giamping", "giamping_gp", "inbox"}
	FetchSources = func() []string {
		out := make([]string, 0, len(SourceOrder))
		for _, s := range SourceOrder {
			if s != "giamping_gp" {
				out = append(out, s)
			}
		}
		return out
	}()
	sourcePriority = map[string]int{
		"vpngate_official": 45, "giamping": 40, "giamping_gp": 35,
		"vpngate_csv": 30, "inbox": 10,
	}
)

func sourceIndex(name string) int {
	for i, s := range SourceOrder {
		if s == name {
			return i
		}
	}
	return len(SourceOrder)
}

// toInt matches the Python helper: trim, drop commas, float-parse, truncate.
func toInt(v any, def int64) int64 {
	switch x := v.(type) {
	case nil:
		return def
	case int:
		return int64(x)
	case int64:
		return x
	case int32:
		return int64(x)
	case uint32:
		return int64(x)
	case uint16:
		return int64(x)
	case uint8:
		return int64(x)
	case uint64:
		return int64(x)
	case float64:
		return int64(x)
	case bool:
		if x {
			return 1
		}
		return 0
	case string:
		s := strings.TrimSpace(strings.ReplaceAll(x, ",", ""))
		if s == "" {
			return def
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return def
		}
		return int64(f)
	}
	return def
}

func toFloat(v any, def float64) float64 {
	switch x := v.(type) {
	case nil:
		return def
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case int32:
		return float64(x)
	case uint64:
		return float64(x)
	case uint32:
		return float64(x)
	case uint16:
		return float64(x)
	case uint8:
		return float64(x)
	case float64:
		return x
	case bool:
		if x {
			return 1
		}
		return 0
	case string:
		s := strings.TrimSpace(strings.ReplaceAll(x, ",", ""))
		if s == "" {
			return def
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return def
		}
		return f
	}
	return def
}

func strOf(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func setNodeField(n Node, key string, val any) { n[key] = val }

var (
	reSpaces   = regexp.MustCompile(`\s+`)
	reIP       = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}$`)
	reHostPort = regexp.MustCompile(`^([^:\s]+):(\d{1,5})$`)
	reSessions = regexp.MustCompile(`(\d+)\s+SESSIONS`)
	reDays     = regexp.MustCompile(`(\d+)\s+DAYS`)
	reMinutes  = regexp.MustCompile(`(?i)\d+\s+(MINS|MINUTES|HOURS|MIN|HRS)\b`)
	reUsers    = regexp.MustCompile(`TOTAL\s+([\d,]+)\s+USERS`)
	reTCPPort  = regexp.MustCompile(`(?i)TCP\s*:\s*(\d+)`)
	reUDPPort  = regexp.MustCompile(`(?i)UDP\s*:\s*(\d+)`)
	reRemote   = regexp.MustCompile(`(?m)^\s*remote\s+(\S+)\s+(\d+)\s*$`)
	reProto    = regexp.MustCompile(`(?m)^\s*proto\s+(\S+)`)
	reDigits   = regexp.MustCompile(`\d+`)
	reGPCC     = regexp.MustCompile(`^[A-Z]{2}$`)
)

func cleanText(v string) string {
	return strings.TrimSpace(reSpaces.ReplaceAllString(strings.ReplaceAll(v, "\r", " "), " "))
}

func cleanOperator(v string) string {
	s := v
	if i := strings.Index(s, "\u2192"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "|"); i >= 0 {
		s = s[:i]
	}
	s = cleanText(s)
	return strings.TrimSpace(strings.Trim(s, ",\u2026."))
}

func stripHost(v string) string {
	return strings.Trim(strings.TrimSpace(strings.ToLower(v)), ".")
}

func validIPv4(s string) bool {
	if !reIP.MatchString(s) {
		return false
	}
	return net.ParseIP(s) != nil
}

// withIP sets ip/ips only for a parseable literal address.
func withIP(rec Node, ip string) Node {
	ip = strings.TrimSpace(ip)
	if !reIP.MatchString(ip) {
		return rec
	}
	if net.ParseIP(ip) == nil {
		return rec
	}
	rec["ip"] = ip
	rec["ips"] = []string{ip}
	return rec
}

func ipSortKey(v string) (int, uint64, string) {
	ip := net.ParseIP(v)
	if ip == nil {
		return 9, 0, v
	}
	if v4 := ip.To4(); v4 != nil {
		var n uint64
		for _, b := range v4 {
			n = n<<8 | uint64(b)
		}
		return 4, n, ""
	}
	v6 := ip.To16()
	var n uint64
	for _, b := range v6[:8] {
		n = n<<8 | uint64(b)
	}
	return 6, n, ""
}

// sortedIPs dedups and sorts by address family then numeric value.
func sortedIPs(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool {
		ai, an, as := ipSortKey(out[i])
		bi, bn, bs := ipSortKey(out[j])
		if ai != bi {
			return ai < bi
		}
		if an != bn {
			return an < bn
		}
		return as < bs
	})
	return out
}

func sameValue(a, b any) bool {
	_, aNum := a.(float64)
	_, aI := a.(int64)
	_, bNum := b.(float64)
	_, bI := b.(int64)
	if (aNum || aI) && (bNum || bI) {
		return abs(toFloat(a, 0)-toFloat(b, 0)) < 1e-9
	}
	if a == nil || b == nil {
		return zeroStr(a) == zeroStr(b)
	}
	switch av := a.(type) {
	case string:
		return av == strOf(b)
	}
	return a == b
}

func zeroStr(v any) string {
	if v == nil {
		return ""
	}
	return strOf(v)
}

func abs(f float64) float64 {
	if f < 0 {
		return -f
	}
	return f
}

func isoToMillis(v any) int64 {
	s := strings.TrimSpace(strOf(v))
	if s == "" {
		return 0
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", s)
	if err != nil {
		return 0
	}
	return t.UnixMilli()
}

func epochSeconds(v any) (float64, bool) {
	ms := isoToMillis(v)
	if ms == 0 {
		return 0, false
	}
	return float64(ms) / 1000, true
}
