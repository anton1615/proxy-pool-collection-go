package vgspeed

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Constants from the live daemon.
const (
	IPATTL     = 6 * 3600
	PCTTL      = 4 * 86400
	SATTL      = 5 * 86400
	X4TTL      = 86400
	X4VPNURL   = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt"
	X4DCURL    = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt"
	IPAFields  = "status,countryCode,isp,org,as,asname,type,mobile,proxy,hosting"
	IPABatchF  = "query,status,countryCode,isp,org,as,asname,type,mobile,proxy,hosting"
	scamHost   = "api13.scamalytics.com"
	proxycheck = "https://proxycheck.io/v2/%s?key=%s&risk=1&vpn=1"
)

var hostingKeywords = regexp.MustCompile(`(?i)(vpn|proxy|softether|hosting|datacenter|data.?center|cloud|vps|colocation|m247|` +
	`digitalocean|ovh|hetzner|choopa|vultr|linode|amazon|aws|google|microsoft|azure|` +
	`oracle|alibaba|tencent|quadranet|reliablesite|psychz|netcup|contabo|leaseweb|` +
	`nforce|server|servers?)`)

// IPARow is one ip-api batch row.
type IPARow struct {
	Query   string
	Status  string
	ISP     string
	Org     string
	AS      string
	ASName  string
	Type    string
	Mobile  bool
	Proxy   bool
	Hosting bool
}

// AssessQuality applies the base rules to one ip-api row.
func AssessQuality(row IPARow) *Profile {
	proxy := row.Proxy
	hosting := row.Hosting
	mobile := row.Mobile
	kind := strings.ToLower(row.Type)
	orgText := joinNonEmpty(row.ISP, row.Org, row.AS, row.ASName, row.Type)
	risk := 0
	if proxy {
		risk += 45
	}
	if hosting {
		risk += 25
	}
	if kind == "business" {
		risk += 6
	}
	if hostingKeywords.MatchString(orgText) {
		risk += 15
	}
	if mobile {
		risk = maxInt(0, risk-20)
	}
	if kind == "isp" && !proxy && !hosting {
		risk = minInt(risk, 10)
	}
	risk = maxInt(0, minInt(100, risk))
	isp := row.ISP
	if isp == "" {
		isp = row.Org
	}
	if isp == "" {
		isp = row.AS
	}
	if kind == "" {
		kind = "unknown"
	}
	return &Profile{
		Proxy: proxy, Hosting: hosting, Mobile: mobile, Kind: kind, ISP: isp,
		Risk: risk, Clean: 100 - risk, Grade: gradeOf(risk),
	}
}

func joinNonEmpty(values ...string) string {
	parts := make([]string, 0, len(values))
	for _, v := range values {
		if v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, " ")
}

func gradeOf(risk int) string {
	switch {
	case risk <= 20:
		return "clean"
	case risk <= 50:
		return "mid"
	default:
		return "risk"
	}
}

// Recompute re-derives risk/clean/grade from the public q flags.
func Recompute(p *Profile) {
	risk := 0
	if p.Proxy {
		risk += 45
	}
	if p.Hosting {
		risk += 25
	}
	if p.Kind == "business" {
		risk += 6
	}
	if hostingKeywords.MatchString(p.ISP) {
		risk += 15
	}
	if p.Mobile {
		risk = maxInt(0, risk-20)
	}
	if p.Kind == "isp" && !p.Proxy && !p.Hosting {
		risk = minInt(risk, 10)
	}
	risk = maxInt(0, minInt(100, risk))
	p.Risk = risk
	p.Clean = 100 - risk
	p.Grade = gradeOf(risk)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Ranges is a sorted IPv4 interval set (X4BNet lists).
type Ranges struct {
	starts []uint32
	ends   []uint32
}

// NewRanges builds a lookup from merged pairs.
func NewRanges(pairs [][2]uint32) *Ranges {
	r := &Ranges{starts: make([]uint32, len(pairs)), ends: make([]uint32, len(pairs))}
	for i, p := range pairs {
		r.starts[i] = p[0]
		r.ends[i] = p[1]
	}
	return r
}

// Has reports whether ip falls in a range.
func (r *Ranges) Has(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	v4 := parsed.To4()
	if v4 == nil {
		return false
	}
	v := ipv4ToUint(v4)
	i := sort.Search(len(r.starts), func(i int) bool { return r.starts[i] > v }) - 1
	return i >= 0 && v <= r.ends[i]
}

func ipv4ToUint(ip net.IP) uint32 {
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

// ParseCIDRs keeps IPv4 networks as [network, broadcast] pairs.
func ParseCIDRs(text string) [][2]uint32 {
	var out [][2]uint32
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		_, network, err := net.ParseCIDR(line)
		if err != nil {
			continue
		}
		v4 := network.IP.To4()
		if v4 == nil {
			continue
		}
		mask := net.IP(network.Mask).To4()
		if mask == nil {
			continue
		}
		start := ipv4ToUint(v4)
		var end uint32
		for i := 0; i < 4; i++ {
			end |= uint32(v4[i]|^mask[i]) << (24 - 8*i)
		}
		out = append(out, [2]uint32{start, end})
	}
	return out
}

// MergeRanges sorts and merges adjacent/overlapping intervals.
func MergeRanges(ranges [][2]uint32) [][2]uint32 {
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i][0] != ranges[j][0] {
			return ranges[i][0] < ranges[j][0]
		}
		return ranges[i][1] < ranges[j][1]
	})
	out := make([][2]uint32, 0, len(ranges))
	for _, r := range ranges {
		if len(out) > 0 && r[0] <= out[len(out)-1][1]+1 {
			if r[1] > out[len(out)-1][1] {
				out[len(out)-1][1] = r[1]
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

// X4Data is the cached X4BNet import.
type X4Data struct {
	TS  string      `json:"ts"`
	VPN [][2]uint32 `json:"vpn"`
	DC  [][2]uint32 `json:"dc"`
}

// LoadX4 reads the cache; a missing or malformed file is an empty set.
func LoadX4(path string) X4Data {
	data, err := os.ReadFile(path)
	if err == nil {
		var raw map[string]json.RawMessage
		if json.Unmarshal(data, &raw) == nil {
			if _, ok := raw["vpn"]; ok {
				var out X4Data
				if json.Unmarshal(data, &out) == nil {
					return out
				}
			}
		}
	}
	return X4Data{}
}

// RefreshX4 downloads and atomically replaces the cache.
func RefreshX4(ctx context.Context, cfg Config, rt *Runtime) (X4Data, error) {
	start := time.Now()
	vpnText, err := HTTPText(ctx, rt, X4VPNURL, 90*time.Second, UserAgent)
	if err != nil {
		return X4Data{}, err
	}
	dcText, err := HTTPText(ctx, rt, X4DCURL, 90*time.Second, UserAgent)
	if err != nil {
		return X4Data{}, err
	}
	out := X4Data{
		TS:  rt.now().UTC().Format("2006-01-02T15:04:05Z"),
		VPN: MergeRanges(ParseCIDRs(vpnText)),
		DC:  MergeRanges(ParseCIDRs(dcText)),
	}
	if err := os.MkdirAll(cfg.Base, 0o755); err != nil {
		return out, err
	}
	f, err := os.CreateTemp(cfg.Base, ".x4ranges-")
	if err != nil {
		return out, err
	}
	tmp := f.Name()
	encErr := json.NewEncoder(f).Encode(out)
	closeErr := f.Close()
	if encErr != nil {
		os.Remove(tmp)
		return out, encErr
	}
	if closeErr != nil {
		os.Remove(tmp)
		return out, closeErr
	}
	if err := os.Rename(tmp, filepath.Clean(cfg.X4Path)); err != nil {
		os.Remove(tmp)
		return out, err
	}
	rt.logf("x4: imported vpn_ranges=%d(%d cidr) dc_ranges=%d(%d cidr) in %.1fs",
		len(out.VPN), strings.Count(vpnText, "\n"), len(out.DC), strings.Count(dcText, "\n"),
		time.Since(start).Seconds())
	return out, nil
}

// X4Ranges returns the cache, refreshing it when stale or forced.
func X4Ranges(ctx context.Context, cfg Config, rt *Runtime, force bool) X4Data {
	data := LoadX4(cfg.X4Path)
	age, ok := ageS(data.TS, rt.now())
	if force || !ok || age > X4TTL {
		refreshed, err := RefreshX4(ctx, cfg, rt)
		if err != nil {
			rt.logf("WARN x4 import failed: %T: %s", err, truncate(err.Error(), 200))
			return data
		}
		return refreshed
	}
	return data
}

// HTTPJSON decodes a JSON response.
func HTTPJSON(ctx context.Context, rt *Runtime, rawurl string, timeout time.Duration, ua string) (any, error) {
	body, err := HTTPText(ctx, rt, rawurl, timeout, ua)
	if err != nil {
		return nil, err
	}
	var out any
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		return nil, err
	}
	return out, nil
}

// HTTPText fetches a body.
func HTTPText(ctx context.Context, rt *Runtime, rawurl string, timeout time.Duration, ua string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, rawurl, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "application/json")
	resp, err := rt.httpClient().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// IPABatchLookup posts up to 100 IPs to ip-api /batch.
func IPABatchLookup(ctx context.Context, rt *Runtime, ips []string) ([]IPARow, error) {
	payload := make([]map[string]string, 0, len(ips))
	for _, ip := range ips {
		payload = append(payload, map[string]string{"query": ip})
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	postCtx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(postCtx, http.MethodPost,
		"http://ip-api.com/batch?fields="+IPABatchF, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "vpngate-speed/1.0")
	resp, err := rt.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var rows []map[string]any
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, err
	}
	out := make([]IPARow, 0, len(rows))
	for _, row := range rows {
		out = append(out, IPARow{
			Query: anyStr(row["query"]), Status: anyStr(row["status"]),
			ISP: anyStr(row["isp"]), Org: anyStr(row["org"]), AS: anyStr(row["as"]),
			ASName: anyStr(row["asname"]), Type: anyStr(row["type"]),
			Mobile: anyBool(row["mobile"]), Proxy: anyBool(row["proxy"]),
			Hosting: anyBool(row["hosting"]),
		})
	}
	return out, nil
}

// PCLookup calls proxycheck.
func PCLookup(ctx context.Context, rt *Runtime, key, ip string) (map[string]any, error) {
	out, err := HTTPJSON(ctx, rt, fmt.Sprintf(proxycheck, pyQuote(ip), pyQuote(key)), 25*time.Second, UserAgent)
	if err != nil {
		return nil, err
	}
	m, _ := out.(map[string]any)
	return m, nil
}

// SALookup calls scamalytics.
func SALookup(ctx context.Context, rt *Runtime, env map[string]string, ip string) (map[string]any, error) {
	host := env["SCAMALYTICS_HOST"]
	if host == "" {
		host = scamHost
	}
	rawurl := fmt.Sprintf("https://%s/v3/%s?key=%s&ip=%s", host,
		pyQuote(env["SCAMALYTICS_USER"]), pyQuote(env["SCAMALYTICS_KEY"]), pyQuote(ip))
	out, err := HTTPJSON(ctx, rt, rawurl, 25*time.Second, UserAgent)
	if err != nil {
		return nil, err
	}
	m, _ := out.(map[string]any)
	return m, nil
}

func pyQuote(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// Counters carry the per-day caps across one cycle.
type Counters struct {
	PC int
	SA int
}

// QualityStats mirrors the Python stats dict.
type QualityStats struct {
	IPA       int
	PC        int
	SA        int
	Vetoed    int
	X4Vpn     int
	X4DC      int
	Updated   int
	SACredits any
}

// RunQuality refreshes the quality profile for targets.
func RunQuality(ctx context.Context, db *DB, cfg Config, rt *Runtime, targets []Target,
	x4 X4Data, pcEnv, saEnv map[string]string, counters *Counters) QualityStats {

	x4vpn := NewRanges(x4.VPN)
	x4dc := NewRanges(x4.DC)
	top := map[string]bool{}
	if len(saEnv) > 0 {
		if t, err := db.TopHosts(cfg.SATopN); err == nil {
			top = t
		}
	}
	stats := QualityStats{}
	now := rt.now()

	// ip-api /batch pre-pass.
	var need []string
	seen := map[string]bool{}
	for _, t := range targets {
		ip := t.IP
		if net.ParseIP(ip) == nil {
			continue
		}
		if seen[ip] {
			continue
		}
		if t.QIP.String == ip && t.Q.String != "" {
			if age, ok := ageS(t.QTS.String, now); ok && age <= IPATTL {
				continue
			}
		}
		seen[ip] = true
		need = append(need, ip)
	}
	fresh := map[string]*Profile{}
	lastIPA := time.Time{}
	for i := 0; i < len(need); i += cfg.IPABatch {
		if ctx.Err() != nil {
			break
		}
		end := i + cfg.IPABatch
		if end > len(need) {
			end = len(need)
		}
		if !lastIPA.IsZero() {
			wait := time.Duration(cfg.IPABatchMinGap*float64(time.Second)) - time.Since(lastIPA)
			if wait > 0 {
				if !rt.sleep(wait) {
					break
				}
			}
		}
		lastIPA = time.Now()
		rows, err := IPABatchLookup(ctx, rt, need[i:end])
		if err != nil {
			rt.logf("WARN ip-api batch %d failed: %T: %s", i/cfg.IPABatch+1, err, truncate(err.Error(), 120))
			continue
		}
		stats.IPA += end - i
		for _, row := range rows {
			if row.Status == "success" && row.Query != "" {
				fresh[row.Query] = AssessQuality(row)
			}
		}
	}

	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		host, ip := t.Host, t.IP
		if net.ParseIP(ip) == nil {
			continue
		}
		x4v := x4vpn.Has(ip)
		x4d := x4dc.Has(ip)
		if x4v {
			stats.X4Vpn++
		}
		if x4d {
			stats.X4DC++
		}

		ipChanged := t.QIP.String != ip
		var q *Profile
		qTS := t.QTS.String
		if !ipChanged && t.Q.String != "" {
			var parsed Profile
			if json.Unmarshal([]byte(t.Q.String), &parsed) == nil {
				q = &parsed
			}
		}
		pcTS := ""
		if !ipChanged {
			pcTS = t.PCTS.String
		}
		var pcType string
		var pcRisk *int
		if !ipChanged {
			pcType = t.PCType.String
			if t.PCRisk.Valid {
				v := int(t.PCRisk.Int64)
				pcRisk = &v
			}
		}
		saScore := (*int)(nil)
		if !ipChanged && t.SAScore.Valid {
			v := int(t.SAScore.Int64)
			saScore = &v
		}
		saTS := ""
		if !ipChanged {
			saTS = t.SATs.String
		}
		veto := 0

		ageQ, haveAgeQ := ageS(qTS, now)
		if q == nil || !haveAgeQ || ageQ > IPATTL {
			if base := fresh[ip]; base != nil {
				copied := *base
				q = &copied
				qTS = rt.now().UTC().Format("2006-01-02T15:04:05Z")
			}
		}
		if q == nil {
			continue
		}

		if x4v && !q.Proxy {
			q.Proxy = true
		}
		if x4d && !q.Hosting {
			q.Hosting = true
		}
		Recompute(q)

		if key := pcEnv["PROXYCHECK_KEY"]; key != "" {
			pcAge, pcHaveAge := ageS(pcTS, now)
			if (pcTS == "" || !pcHaveAge || pcAge > PCTTL) && counters.PC < cfg.PCDailyMax {
				res, err := PCLookup(ctx, rt, key, ip)
				if err != nil {
					rt.logf("WARN proxycheck %s failed: %T", ip, err)
				} else {
					stats.PC++
					counters.PC++
					_ = db.CounterAdd(DayKey("pc_calls", now), 1)
					block, _ := res[ip].(map[string]any)
					if block != nil {
						if pr, ok := intOf(block["risk"]); ok {
							q.Risk = maxInt(q.Risk, pr)
							q.Clean = 100 - q.Risk
							q.Grade = gradeOf(q.Risk)
							v := pr
							pcRisk = &v
						}
						if pt := anyStr(block["type"]); pt != "" {
							q.PType = truncate(pt, 24)
							pcType = q.PType
						}
						pcTS = rt.now().UTC().Format("2006-01-02T15:04:05Z")
					}
				}
			}
		}

		saResPrev := 0
		if !ipChanged && t.SAResproxy.Valid {
			saResPrev = int(t.SAResproxy.Int64)
		}
		var sa *SA
		if saScore != nil || saTS != "" || saResPrev != 0 {
			sa = &SA{Score: saScore, TS: saTS, Resproxy: saResPrev != 0}
		}
		if saEnv != nil && saEnv["SCAMALYTICS_KEY"] != "" && top[host] && counters.SA < cfg.SADailyMax {
			saAge, saHaveAge := ageS(saTS, now)
			if saTS == "" || !saHaveAge || saAge > SATTL {
				res, err := SALookup(ctx, rt, saEnv, ip)
				if err != nil {
					rt.logf("WARN scamalytics %s failed: %T", ip, err)
				} else {
					stats.SA++
					counters.SA++
					_ = db.CounterAdd(DayKey("sa_calls", now), 1)
					blk, _ := res["scamalytics"].(map[string]any)
					if blk != nil {
						proxy, _ := blk["scamalytics_proxy"].(map[string]any)
						credits, _ := blk["credits"].(map[string]any)
						if credits != nil && credits["remaining"] != nil {
							stats.SACredits = credits["remaining"]
						}
						scoreVal, hasScore := intOf(blk["scamalytics_score"])
						var scorePtr *int
						if hasScore {
							scorePtr = &scoreVal
						}
						sa = &SA{
							Score:    scorePtr,
							Resproxy: anyBool(proxy["is_resproxy"]),
							VPN:      anyBool(proxy["is_vpn"]),
							DC:       anyBool(proxy["is_datacenter"]),
							TS:       rt.now().UTC().Format("2006-01-02T15:04:05Z"),
						}
						if sa.Resproxy || (scorePtr != nil && *scorePtr >= 75) {
							veto = 1
							stats.Vetoed++
						}
					}
				}
			}
		}
		if sa != nil && (sa.Resproxy || (sa.Score != nil && *sa.Score >= 75)) {
			veto = 1
		}

		if qTS == "" {
			qTS = rt.now().UTC().Format("2006-01-02T15:04:05Z")
		}
		if err := db.WriteQuality(host, q, ip, qTS, veto, x4v, x4d, pcTS, pcType, pcRisk, sa); err != nil {
			return stats
		}
		if err := db.UpsertQualityTable(ip, q, rt.now()); err != nil {
			return stats
		}
		stats.Updated++
	}
	return stats
}

func anyStr(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return ""
	default:
		return fmt.Sprint(x)
	}
}

func anyBool(v any) bool {
	b, _ := v.(bool)
	return b
}

func intOf(v any) (int, bool) {
	switch x := v.(type) {
	case float64:
		return int(x), true
	case int:
		return x, true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		if err == nil {
			return n, true
		}
	}
	return 0, false
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
