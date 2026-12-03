package vgspeed

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// SchemaSQL is the hub's schema, copied from vpngate-hub.py NODE_SCHEMA_SQL.
// The daemon only needs nodes/meta/quality; the full schema is kept so a test
// fixture is byte-compatible with the Python baseline.
const SchemaSQL = `
CREATE TABLE IF NOT EXISTS nodes (
  host TEXT PRIMARY KEY,
  ip TEXT DEFAULT '',
  ips TEXT DEFAULT '[]',
  tcp_port INTEGER DEFAULT 0,
  udp_port INTEGER DEFAULT 0,
  cc TEXT DEFAULT '',
  country_long TEXT DEFAULT '',
  city TEXT DEFAULT '',
  operator TEXT DEFAULT '',
  sessions INTEGER DEFAULT 0,
  total_users INTEGER DEFAULT 0,
  score REAL DEFAULT 0,
  speed_mbps REAL DEFAULT 0,
  uptime_days INTEGER DEFAULT 0,
  sources TEXT DEFAULT '[]',
  source_seen TEXT DEFAULT '{}',
  first_seen TEXT DEFAULT '',
  last_seen TEXT DEFAULT '',
  last_changed TEXT DEFAULT '',
  last_ok TEXT DEFAULT '',
  last_probe_ts TEXT DEFAULT '',
  rtt_ms INTEGER DEFAULT 0,
  alive INTEGER DEFAULT 0,
  gp INTEGER DEFAULT 0,
  alive_ewma REAL,
  streak INTEGER DEFAULT 0,
  flap INTEGER DEFAULT 0,
  probe_n INTEGER DEFAULT 0,
  probe_ok INTEGER DEFAULT 0,
  prev_alive INTEGER DEFAULT -1,
  src_score REAL DEFAULT 0,
  fail_run INTEGER DEFAULT 0,
  sp_ewma REAL, sp_n INTEGER DEFAULT 0, sp_last REAL, sp_ts TEXT,
  sp_fail INTEGER DEFAULT 0,
  q TEXT, q_ip TEXT, q_ts TEXT, veto INTEGER DEFAULT 0,
  pc_ts TEXT, pc_type TEXT, pc_risk INTEGER,
  sa_score INTEGER, sa_resproxy INTEGER, sa_vpn INTEGER, sa_dc INTEGER, sa_ts TEXT,
  x4_vpn INTEGER DEFAULT 0, x4_dc INTEGER DEFAULT 0,
  surv_ewma REAL, alive_long INTEGER DEFAULT 0, surv_ts TEXT,
  u_ok INTEGER DEFAULT 0, u_ewma REAL, u_streak INTEGER DEFAULT 0, u_flap INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT,
  duration_s REAL DEFAULT 0,
  added INTEGER DEFAULT 0,
  updated INTEGER DEFAULT 0,
  unchanged INTEGER DEFAULT 0,
  missing INTEGER DEFAULT 0,
  total INTEGER DEFAULT 0,
  alive INTEGER DEFAULT 0,
  errors TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS quality (
  ip TEXT PRIMARY KEY,
  q TEXT,
  ts INTEGER DEFAULT 0,
  scam REAL,
  sts INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
`

// SpeedColumns are the additive node columns owned by this daemon
// (vpngate-speed.py SPEED_COLUMNS).
var SpeedColumns = [][2]string{
	{"sp_ewma", "REAL"}, {"sp_n", "INTEGER DEFAULT 0"}, {"sp_last", "REAL"},
	{"sp_ts", "TEXT"}, {"sp_fail", "INTEGER DEFAULT 0"},
	{"q", "TEXT"}, {"q_ip", "TEXT"}, {"q_ts", "TEXT"}, {"veto", "INTEGER DEFAULT 0"},
	{"pc_ts", "TEXT"}, {"pc_type", "TEXT"}, {"pc_risk", "INTEGER"},
	{"sa_score", "INTEGER"}, {"sa_resproxy", "INTEGER"}, {"sa_vpn", "INTEGER"},
	{"sa_dc", "INTEGER"}, {"sa_ts", "TEXT"},
	{"x4_vpn", "INTEGER DEFAULT 0"}, {"x4_dc", "INTEGER DEFAULT 0"},
	{"surv_ewma", "REAL"}, {"alive_long", "INTEGER DEFAULT 0"}, {"surv_ts", "TEXT"},
	{"u_ok", "INTEGER DEFAULT 0"}, {"u_ewma", "REAL"},
	{"u_streak", "INTEGER DEFAULT 0"}, {"u_flap", "INTEGER DEFAULT 0"},
}

// DB is one sqlite handle with the daemon's WAL pragmas. database/sql with a
// single connection serializes writers, matching the Python single connection.
type DB struct {
	db *sql.DB
}

// ApplySchema runs the full hub schema. Tests use it; the daemon itself only
// applies the additive speed columns to an existing hub database.
func ApplySchema(db *sql.DB, schema string) error {
	for _, stmt := range strings.Split(schema, ";") {
		if strings.TrimSpace(stmt) == "" {
			continue
		}
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

// Open opens path with the Python daemon's pragmas (WAL, NORMAL, 60 s busy,
// 8 MiB WAL limit).
func Open(path string) (*DB, error) {
	if err := os.MkdirAll(filepathDir(path), 0o700); err != nil {
		return nil, err
	}
	dsn := "file:" + path + "?_pragma=busy_timeout(60000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	var mode string
	if err := db.QueryRow("PRAGMA journal_mode=WAL").Scan(&mode); err != nil {
		db.Close()
		return nil, fmt.Errorf("journal_mode: %w", err)
	}
	if _, err := db.Exec("PRAGMA synchronous=NORMAL"); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec("PRAGMA journal_size_limit=8388608"); err != nil {
		db.Close()
		return nil, err
	}
	return &DB{db: db}, nil
}

func filepathDir(p string) string {
	if i := strings.LastIndexByte(p, '/'); i > 0 {
		return p[:i]
	}
	return "."
}

// Close releases the handle.
func (d *DB) Close() error {
	if d == nil || d.db == nil {
		return nil
	}
	return d.db.Close()
}

// EnsureColumns adds any missing additive speed column. It returns the added
// names so the caller can log them.
func (d *DB) EnsureColumns() ([]string, error) {
	have, err := d.columns()
	if err != nil {
		return nil, err
	}
	var added []string
	for _, col := range SpeedColumns {
		if have[col[0]] {
			continue
		}
		if _, err := d.db.Exec(fmt.Sprintf("ALTER TABLE nodes ADD COLUMN %s %s", col[0], col[1])); err != nil {
			return added, err
		}
		added = append(added, col[0])
	}
	return added, nil
}

func (d *DB) columns() (map[string]bool, error) {
	rows, err := d.db.Query("PRAGMA table_info(nodes)")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	have := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, typ string
		var notnull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		have[name] = true
	}
	return have, rows.Err()
}

// ScrubScam clears the legacy quality.scam column and returns the row count it
// cleared. Scamalytics data must never be published.
func (d *DB) ScrubScam() (int, error) {
	var n int
	if err := d.db.QueryRow("SELECT COUNT(*) FROM quality WHERE scam IS NOT NULL").Scan(&n); err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, nil
	}
	_, err := d.db.Exec("UPDATE quality SET scam=NULL WHERE scam IS NOT NULL")
	return n, err
}

// WALTruncate is the best-effort checkpoint+truncate from the resident side.
func (d *DB) WALTruncate(logf func(string)) {
	for attempt := 1; attempt <= 3; attempt++ {
		_, _ = d.db.Exec("PRAGMA busy_timeout=0")
		var busy, logPages, ckpt int
		err := d.db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logPages, &ckpt)
		if err == nil && busy == 0 {
			_, _ = d.db.Exec("PRAGMA busy_timeout=60000")
			return
		}
		if attempt < 3 {
			time.Sleep(500 * time.Millisecond)
			continue
		}
		if err != nil {
			logf(fmt.Sprintf("WARN wal_truncate failed: %v", err))
		} else {
			logf(fmt.Sprintf("WAL: truncate blocked (log=%d pages) -- retry next cycle", logPages))
		}
	}
	_, _ = d.db.Exec("PRAGMA busy_timeout=60000")
}

// CounterAdd increments a meta counter.
func (d *DB) CounterAdd(key string, n int) error {
	_, err := d.db.Exec(
		"INSERT INTO meta(key,value) VALUES(?,?)"+
			" ON CONFLICT(key) DO UPDATE SET value=CAST(CAST(meta.value AS INTEGER)+? AS TEXT)",
		key, strconv.Itoa(n), n)
	return err
}

// CounterGet reads a meta counter.
func (d *DB) CounterGet(key string) int {
	var raw string
	if err := d.db.QueryRow("SELECT value FROM meta WHERE key=?", key).Scan(&raw); err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0
	}
	return n
}

// DayKey is "<prefix>:<UTC date>".
func DayKey(prefix string, now time.Time) string {
	return prefix + ":" + now.UTC().Format("2006-01-02")
}

// ResetSpeedState clears every speed measurement so the next visits rebuild it
// from zero under the current semantics. u_* and quality columns are kept.
func (d *DB) ResetSpeedState(now time.Time, logf func(string)) (nodes, verified int, err error) {
	var verifiedN sql.NullInt64
	row := d.db.QueryRow("SELECT COUNT(*) n, SUM(CASE WHEN sp_ewma IS NOT NULL AND sp_ewma > 0 THEN 1 ELSE 0 END) ok FROM nodes")
	if err := row.Scan(&nodes, &verifiedN); err != nil {
		return 0, 0, err
	}
	verified = int(verifiedN.Int64)
	if _, err := d.db.Exec("UPDATE nodes SET sp_ewma=NULL, sp_n=0, sp_last=NULL, sp_ts=NULL, sp_fail=0"); err != nil {
		return 0, 0, err
	}
	if _, err := d.db.Exec("INSERT INTO meta(key,value) VALUES('sp_semantics',?) "+
		"ON CONFLICT(key) DO UPDATE SET value=excluded.value", SpeedSemantics); err != nil {
		return 0, 0, err
	}
	if logf != nil {
		logf(fmt.Sprintf("db: reset speed state on %d node(s) (was %d verified) -> semantics=%s",
			nodes, verified, SpeedSemantics))
	}
	return nodes, verified, nil
}

// Semantics reads meta.sp_semantics (empty when unset).
func (d *DB) Semantics() (string, error) {
	var v string
	err := d.db.QueryRow("SELECT value FROM meta WHERE key='sp_semantics'").Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

// Result is one node measurement.
type Result struct {
	OK       bool
	Median   *float64
	Samples  []float64
	Retries  int
	Wall     float64
	TimedOut bool
}

// WriteSpeed persists one visit. A success advances EWMA; a failure stores
// SP_BAD (-1), bumps sp_fail and still advances sp_ts.
func (d *DB) WriteSpeed(host string, res Result, now time.Time) error {
	return d.WriteSpeedAlpha(host, res, now, 0.3)
}

// WriteSpeedAlpha is WriteSpeed with the configured u_ewma alpha
// (SPEED_U_ALPHA).
func (d *DB) WriteSpeedAlpha(host string, res Result, now time.Time, alpha float64) error {
	ts := now.UTC().Format("2006-01-02T15:04:05Z")
	var spEWMA, uEWMA sql.NullFloat64
	var uStreak, uFlap, uOK sql.NullInt64
	err := d.db.QueryRow("SELECT sp_ewma, u_ewma, u_streak, u_flap, u_ok FROM nodes WHERE host=?",
		host).Scan(&spEWMA, &uEWMA, &uStreak, &uFlap, &uOK)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	uUpdate := func(usable bool) (float64, int, int) {
		v := 0.0
		if usable {
			v = 1.0
		}
		var u float64
		if !uEWMA.Valid {
			u = v
		} else {
			u = alpha*v + (1-alpha)*uEWMA.Float64
		}
		streak := 0
		if usable {
			streak = int(uStreak.Int64) + 1
		}
		flap := int(uFlap.Int64)
		prevOK := int64(-1)
		if uOK.Valid {
			prevOK = uOK.Int64
		}
		if prevOK >= 0 && (prevOK != 0) != usable {
			flap++
		}
		return round3(u), streak, flap
	}
	if !res.OK {
		u, streak, flap := uUpdate(false)
		_, err := d.db.Exec("UPDATE nodes SET sp_ewma=?, sp_last=?, sp_ts=?,"+
			" sp_fail=COALESCE(sp_fail,0)+1, u_ok=0, u_ewma=?, u_streak=?, u_flap=? WHERE host=?",
			-1.0, -1.0, ts, u, streak, flap, host)
		return err
	}
	var prev sql.NullFloat64
	prev = spEWMA
	var base *float64
	if prev.Valid && prev.Float64 > 0 {
		v := prev.Float64
		base = &v
	}
	var median float64
	if res.Median != nil {
		median = *res.Median
	}
	var ewma float64
	if base == nil {
		ewma = median
	} else {
		ewma = 0.3*median + 0.7*(*base)
	}
	u, streak, flap := uUpdate(true)
	_, err = d.db.Exec("UPDATE nodes SET sp_ewma=?, sp_n=COALESCE(sp_n,0)+1, sp_last=?, sp_ts=?,"+
		" sp_fail=0, u_ok=1, u_ewma=?, u_streak=?, u_flap=? WHERE host=?",
		round3(ewma), round3(median), ts, u, streak, flap, host)
	return err
}

// round3 matches Python round(x, 3) for the values this daemon produces.
func round3(v float64) float64 {
	s := strconv.FormatFloat(v, 'f', 3, 64)
	out, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return v
	}
	return out
}

// Profile is the published quality object. Field order matches the Python dict
// insertion order so the stored JSON keeps the same shape.
type Profile struct {
	Proxy   bool   `json:"proxy"`
	Hosting bool   `json:"hosting"`
	Mobile  bool   `json:"mobile"`
	Kind    string `json:"kind"`
	ISP     string `json:"isp"`
	Risk    int    `json:"risk"`
	Clean   int    `json:"clean"`
	Grade   string `json:"grade"`
	PType   string `json:"ptype,omitempty"`
}

// MarshalJSON emits the same separators Python's json.dumps uses.
func (p Profile) MarshalJSON() ([]byte, error) {
	var b strings.Builder
	b.WriteString(`{"proxy": `)
	b.WriteString(strconv.FormatBool(p.Proxy))
	b.WriteString(`, "hosting": `)
	b.WriteString(strconv.FormatBool(p.Hosting))
	b.WriteString(`, "mobile": `)
	b.WriteString(strconv.FormatBool(p.Mobile))
	b.WriteString(`, "kind": `)
	b.WriteString(quoteJSON(p.Kind))
	b.WriteString(`, "isp": `)
	b.WriteString(quoteJSON(p.ISP))
	b.WriteString(`, "risk": `)
	b.WriteString(strconv.Itoa(p.Risk))
	b.WriteString(`, "clean": `)
	b.WriteString(strconv.Itoa(p.Clean))
	b.WriteString(`, "grade": `)
	b.WriteString(quoteJSON(p.Grade))
	if p.PType != "" {
		b.WriteString(`, "ptype": `)
		b.WriteString(quoteJSON(p.PType))
	}
	b.WriteString("}")
	return []byte(b.String()), nil
}

func quoteJSON(s string) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}

// SA is the internal scamalytics verdict (never stored in q).
type SA struct {
	Score    *int
	TS       string
	Resproxy bool
	VPN      bool
	DC       bool
}

// WriteQuality updates one node row and the legacy quality table.
func (d *DB) WriteQuality(host string, q *Profile, qIP, qTS string, veto int,
	x4v, x4d bool, pcTS, pcType string, pcRisk *int, sa *SA) error {

	var qRaw any
	if q != nil {
		b, err := json.Marshal(q)
		if err != nil {
			return err
		}
		qRaw = string(b)
	}
	pcTSArg := pcTS
	var pcTypeArg any
	if pcType != "" {
		pcTypeArg = pcType
	}
	var pcRiskArg any
	if pcRisk != nil {
		pcRiskArg = *pcRisk
	}
	var saScore, saRes, saVPN, saDC, saTS any
	if sa != nil {
		if sa.Score != nil {
			saScore = *sa.Score
		}
		saRes = boolInt(sa.Resproxy)
		saVPN = boolInt(sa.VPN)
		saDC = boolInt(sa.DC)
		saTS = sa.TS
	}
	x4vI, x4dI := boolInt(x4v), boolInt(x4d)
	_, err := d.db.Exec("UPDATE nodes SET q=?, q_ip=?, q_ts=?, veto=?, x4_vpn=?, x4_dc=?,"+
		" pc_ts=?, pc_type=?, pc_risk=?, sa_score=?, sa_resproxy=?, sa_vpn=?, sa_dc=?, sa_ts=?"+
		" WHERE host=?",
		qRaw, qIP, qTS, veto, x4vI, x4dI, pcTSArg, pcTypeArg, pcRiskArg,
		saScore, saRes, saVPN, saDC, saTS, host)
	return err
}

// UpsertQualityTable keeps the legacy quality table for hub:quality publication.
// scam is deliberately never written.
func (d *DB) UpsertQualityTable(ip string, q *Profile, now time.Time) error {
	qRaw, err := json.Marshal(q)
	if err != nil {
		return err
	}
	ms := now.UnixMilli()
	_, err = d.db.Exec("INSERT INTO quality(ip,q,ts,scam,sts) VALUES(?,?,?,NULL,?)"+
		" ON CONFLICT(ip) DO UPDATE SET q=excluded.q,ts=excluded.ts, sts=excluded.sts",
		ip, string(qRaw), ms, ms)
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Target is one row selected for measurement.
type Target struct {
	Host       string
	IP         string
	GP         sql.NullString
	TCPPort    sql.NullInt64
	UDPPort    sql.NullInt64
	SPTS       sql.NullString
	SPEWMA     sql.NullFloat64
	SPN        sql.NullInt64
	SPFail     sql.NullInt64
	Q          sql.NullString
	QIP        sql.NullString
	QTS        sql.NullString
	PCTS       sql.NullString
	PCType     sql.NullString
	PCRisk     sql.NullInt64
	SAScore    sql.NullInt64
	SAResproxy sql.NullInt64
	SATs       sql.NullString
	X4Vpn      sql.NullInt64
	X4DC       sql.NullInt64
}

const targetSQL = `
SELECT host, ip, gp, tcp_port, udp_port, sp_ts, sp_ewma, sp_n, sp_fail,
       q, q_ip, q_ts, pc_ts, pc_type, pc_risk,
       sa_score, sa_resproxy, sa_ts, x4_vpn, x4_dc
  FROM nodes
 WHERE alive=1 AND ip IS NOT NULL AND ip <> ''
   AND NOT (COALESCE(sp_fail,0) >= ? AND COALESCE(sp_ewma,0) <> -1
            AND sp_ts IS NOT NULL AND sp_ts <> '' AND sp_ts > ?)
   AND NOT (COALESCE(sp_ewma,0) = -1
            AND sp_ts IS NOT NULL AND sp_ts <> '' AND sp_ts > ?)
 ORDER BY (sp_ts IS NULL OR sp_ts='') DESC,
          sp_ts ASC
 LIMIT ?`

// PickTargetsCooldown is PickTargets with the configured cooldown values.
func (d *DB) PickTargetsCooldown(limit, failN int, failS, deadS float64, onlyHosts []string, now time.Time) ([]Target, error) {
	cutoff := isoOf(now.Add(-time.Duration(failS * float64(time.Second))))
	deadCutoff := isoOf(now.Add(-time.Duration(deadS * float64(time.Second))))
	sqlText := targetSQL
	args := []any{failN, cutoff, deadCutoff}
	if len(onlyHosts) > 0 {
		sqlText = strings.Replace(sqlText, " ORDER BY",
			" AND host IN ("+strings.TrimSuffix(strings.Repeat("?,", len(onlyHosts)), ",")+") ORDER BY", 1)
		for _, h := range onlyHosts {
			args = append(args, h)
		}
	}
	args = append(args, limit)
	rows, err := d.db.Query(sqlText, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Target
	for rows.Next() {
		var t Target
		if err := rows.Scan(&t.Host, &t.IP, &t.GP, &t.TCPPort, &t.UDPPort,
			&t.SPTS, &t.SPEWMA, &t.SPN, &t.SPFail,
			&t.Q, &t.QIP, &t.QTS, &t.PCTS, &t.PCType, &t.PCRisk,
			&t.SAScore, &t.SAResproxy, &t.SATs, &t.X4Vpn, &t.X4DC); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// PickQualityBackfill selects alive nodes whose profile is missing or stale.
func (d *DB) PickQualityBackfill(limit int, ttlS float64, now time.Time) ([]Target, error) {
	if limit <= 0 {
		return nil, nil
	}
	cutoff := isoOf(now.Add(-time.Duration(ttlS * float64(time.Second))))
	rows, err := d.db.Query(`SELECT host, ip, q, q_ip, q_ts, pc_ts, pc_type, pc_risk,
       sa_score, sa_resproxy, sa_ts, x4_vpn, x4_dc
  FROM nodes WHERE alive=1 AND ip IS NOT NULL AND ip <> ''
   AND (q IS NULL OR q='' OR q_ip IS NULL OR q_ip<>ip
        OR q_ts IS NULL OR q_ts='' OR q_ts < ?)
 ORDER BY (q IS NULL) DESC, sessions DESC LIMIT ?`, cutoff, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Target
	for rows.Next() {
		var t Target
		if err := rows.Scan(&t.Host, &t.IP, &t.Q, &t.QIP, &t.QTS, &t.PCTS, &t.PCType,
			&t.PCRisk, &t.SAScore, &t.SAResproxy, &t.SATs, &t.X4Vpn, &t.X4DC); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// Due reports whether the oldest alive measurement is at least minAge old.
func (d *DB) Due(minAgeS float64, now time.Time) (bool, error) {
	var m sql.NullString
	var n sql.NullInt64
	err := d.db.QueryRow("SELECT MIN(sp_ts) AS m,"+
		" SUM(CASE WHEN sp_ts IS NULL OR sp_ts='' THEN 1 ELSE 0 END) AS n"+
		" FROM nodes WHERE alive=1").Scan(&m, &n)
	if err != nil {
		return false, err
	}
	if n.Int64 > 0 {
		return true, nil
	}
	if !m.Valid || m.String == "" {
		return true, nil
	}
	ts, ok := isoToEpoch(m.String)
	if !ok {
		return true, nil
	}
	return float64(now.Unix())-ts >= minAgeS, nil
}

// TopHosts returns the host names of the highest-score alive nodes.
func (d *DB) TopHosts(n int) (map[string]bool, error) {
	rows, err := d.db.Query("SELECT host FROM nodes WHERE alive=1 ORDER BY score DESC LIMIT ?", n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		out[h] = true
	}
	return out, rows.Err()
}

func isoOf(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

func isoToEpoch(s string) (float64, bool) {
	t, err := time.Parse("2006-01-02T15:04:05Z", s)
	if err != nil {
		return 0, false
	}
	return float64(t.Unix()), true
}

func ageS(s string, now time.Time) (float64, bool) {
	// Python accepts a DATETIME with seconds precision only. An empty value or
	// a parse failure yields None.
	if s == "" {
		return 0, false
	}
	ts, ok := isoToEpoch(s)
	if !ok {
		return 0, false
	}
	return float64(now.Unix()) - ts, true
}
