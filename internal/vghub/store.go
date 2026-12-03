package vghub

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// NodeColumnOrder is the frozen upsert column list (save_nodes never touches
// the daemon-owned tail columns).
var NodeColumnOrder = []string{
	"host", "ip", "ips", "tcp_port", "udp_port", "cc", "country_long", "city",
	"operator", "sessions", "total_users", "score", "speed_mbps", "uptime_days",
	"sources", "source_seen", "first_seen", "last_seen", "last_changed",
	"last_ok", "last_probe_ts", "rtt_ms", "alive", "gp",
	"alive_ewma", "streak", "flap", "probe_n", "probe_ok", "prev_alive", "src_score",
	"fail_run",
}

// NodeSchemaSQL is byte-compatible with the live Python schema.
const NodeSchemaSQL = `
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
  -- vpngate-speed daemon (2026-10-05): measured speed + quality profile + veto.
  -- owned exclusively by /usr/local/sbin/vpngate-speed.py; the hub only reads them
  -- (they are deliberately absent from NODE_COLUMN_ORDER so save_nodes() never
  -- clobbers them).  scamalytics-derived columns are INTERNAL ONLY — never published.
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

func insertNodeSQL() string {
	cols := strings.Join(NodeColumnOrder, ", ")
	q := strings.TrimSuffix(strings.Repeat("?, ", len(NodeColumnOrder)), ", ")
	updates := make([]string, 0, len(NodeColumnOrder)-1)
	for _, c := range NodeColumnOrder {
		if c != "host" {
			updates = append(updates, c+"=excluded."+c)
		}
	}
	return "INSERT INTO nodes(" + cols + ") VALUES(" + q + ") ON CONFLICT(host) DO UPDATE SET " +
		strings.Join(updates, ", ")
}

// DB owns one sqlite handle for the hub's single-writer round.
type DB struct {
	sql  *sql.DB
	path string
	mode string
}

// OpenDB opens (or creates) the store with the live pragmas and migration.
func OpenDB(path, journalMode string) (*DB, error) {
	if journalMode == "" {
		journalMode = "WAL"
	}
	dsn := "file:" + path + "?_pragma=busy_timeout(30000)"
	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	conn.SetMaxOpenConns(1)
	if err := conn.Ping(); err != nil {
		conn.Close()
		return nil, err
	}
	for _, pragma := range []string{
		"PRAGMA journal_mode=" + journalMode,
		"PRAGMA synchronous=NORMAL",
		"PRAGMA busy_timeout=30000",
	} {
		if _, err := conn.Exec(pragma); err != nil {
			conn.Close()
			return nil, fmt.Errorf("%s: %w", pragma, err)
		}
	}
	if strings.EqualFold(journalMode, "WAL") {
		if _, err := conn.Exec("PRAGMA journal_size_limit=8388608"); err != nil {
			conn.Close()
			return nil, err
		}
	}
	if _, err := conn.Exec(NodeSchemaSQL); err != nil {
		conn.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	d := &DB{sql: conn, path: path, mode: journalMode}
	if err := d.migrate(); err != nil {
		conn.Close()
		return nil, err
	}
	return d, nil
}

// Close closes the handle.
func (d *DB) Close() error { return d.sql.Close() }

// SQL exposes the handle for the round's own reads/writes.
func (d *DB) SQL() *sql.DB { return d.sql }

func (d *DB) migrate() error {
	rows, err := d.sql.Query("PRAGMA table_info(nodes)")
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, typ string
		var notnull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		have[name] = true
	}
	rows.Close()
	additions := []struct{ col, decl string }{
		{"alive_ewma", "REAL"},
		{"streak", "INTEGER DEFAULT 0"},
		{"flap", "INTEGER DEFAULT 0"},
		{"probe_n", "INTEGER DEFAULT 0"},
		{"probe_ok", "INTEGER DEFAULT 0"},
		{"prev_alive", "INTEGER DEFAULT -1"},
		{"src_score", "REAL DEFAULT 0"},
		{"fail_run", "INTEGER DEFAULT 0"},
		{"sp_ewma", "REAL"}, {"sp_n", "INTEGER DEFAULT 0"},
		{"sp_last", "REAL"}, {"sp_ts", "TEXT"},
		{"sp_fail", "INTEGER DEFAULT 0"},
		{"q", "TEXT"}, {"q_ip", "TEXT"}, {"q_ts", "TEXT"},
		{"veto", "INTEGER DEFAULT 0"},
		{"pc_ts", "TEXT"}, {"pc_type", "TEXT"}, {"pc_risk", "INTEGER"},
		{"sa_score", "INTEGER"}, {"sa_resproxy", "INTEGER"},
		{"sa_vpn", "INTEGER"}, {"sa_dc", "INTEGER"}, {"sa_ts", "TEXT"},
		{"x4_vpn", "INTEGER DEFAULT 0"}, {"x4_dc", "INTEGER DEFAULT 0"},
		{"surv_ewma", "REAL"}, {"alive_long", "INTEGER DEFAULT 0"},
		{"surv_ts", "TEXT"},
		{"u_ok", "INTEGER DEFAULT 0"}, {"u_ewma", "REAL"},
		{"u_streak", "INTEGER DEFAULT 0"}, {"u_flap", "INTEGER DEFAULT 0"},
	}
	added := make([]string, 0)
	for _, add := range additions {
		if have[add.col] {
			continue
		}
		if _, err := d.sql.Exec("ALTER TABLE nodes ADD COLUMN " + add.col + " " + add.decl); err != nil {
			return err
		}
		added = append(added, add.col)
	}
	if len(added) == 0 {
		return nil
	}
	if contains(added, "src_score") {
		if _, err := d.sql.Exec("UPDATE nodes SET src_score = score, score = 0"); err != nil {
			return err
		}
	}
	if contains(added, "alive_ewma") {
		if _, err := d.sql.Exec("UPDATE nodes SET alive_ewma = CAST(alive AS REAL)"); err != nil {
			return err
		}
	}
	if contains(added, "prev_alive") {
		if _, err := d.sql.Exec("UPDATE nodes SET prev_alive = alive"); err != nil {
			return err
		}
	}
	return nil
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

func jsonText(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func jsonLoad(text string, def any) any {
	var v any
	if err := json.Unmarshal([]byte(text), &v); err != nil || v == nil {
		return def
	}
	return v
}

// nodeToRow mirrors the Python tuple order exactly.
func nodeToRow(host string, node Node) []any {
	ips := toStrings(node["ips"])
	if len(ips) == 0 {
		if ip := strOf(node["ip"]); ip != "" {
			ips = []string{ip}
		}
	}
	prev := toInt(node["prev_alive"], -1)
	if node["prev_alive"] == nil {
		prev = -1
	}
	return []any{
		host,
		strOf(node["ip"]),
		jsonText(sortedIPs(ips)),
		toInt(node["tcp_port"], 0),
		toInt(node["udp_port"], 0),
		truncate8(strOf(node["country"])),
		strOf(node["country_long"]),
		strOf(node["city"]),
		strOf(node["operator"]),
		toInt(node["sessions"], 0),
		toInt(node["total_users"], 0),
		toInt(node["score_own"], 0),
		toFloat(node["speed_mbps"], 0),
		toInt(node["uptime_days"], 0),
		jsonText(toStrings(node["sources"])),
		jsonText(stringMap(node["source_seen"])),
		strOf(node["first_seen"]),
		strOf(node["last_seen"]),
		strOf(node["last_changed"]),
		strOf(node["last_ok"]),
		strOf(node["last_probe_ts"]),
		toInt(node["rtt_ms"], 0),
		boolInt(toInt(node["alive"], 0) != 0),
		boolInt(toInt(node["gp"], 0) != 0),
		nilIfNil(node["alive_ewma"]),
		toInt(node["streak"], 0),
		toInt(node["flap"], 0),
		toInt(node["probe_n"], 0),
		toInt(node["probe_ok"], 0),
		prev,
		toFloat(node["score"], 0),
		toInt(node["fail_run"], 0),
	}
}

func truncate8(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func nilIfNil(v any) any {
	if v == nil {
		return nil
	}
	return v
}

// SaveNodes upserts the whole store in chunked, per-chunk-committed transactions.
func (d *DB) SaveNodes(nodes *Nodes, chunk int) error {
	if chunk <= 0 {
		chunk = 2000
	}
	stmt := insertNodeSQL()
	rows := make([][]any, 0, nodes.Len())
	for _, host := range nodes.order {
		rows = append(rows, nodeToRow(host, nodes.m[host]))
	}
	for start := 0; start < len(rows); start += chunk {
		end := start + chunk
		if end > len(rows) {
			end = len(rows)
		}
		tx, err := d.sql.Begin()
		if err != nil {
			return err
		}
		for _, row := range rows[start:end] {
			if _, err := tx.Exec(stmt, row...); err != nil {
				tx.Rollback()
				return err
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// LoadNodes reads every node row into the Python-shaped dict.
func (d *DB) LoadNodes() (*Nodes, error) {
	out := NewNodes()
	rows, err := d.sql.Query("SELECT * FROM nodes")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		d := map[string]any{}
		for i, c := range cols {
			v := vals[i]
			if b, ok := v.([]byte); ok {
				v = string(b)
			}
			d[c] = v
		}
		host := strOf(d["host"])
		node := Node{
			"host":          host,
			"ip":            strOf(d["ip"]),
			"tcp_port":      toInt(d["tcp_port"], 0),
			"udp_port":      toInt(d["udp_port"], 0),
			"country":       strOf(d["cc"]),
			"country_long":  strOf(d["country_long"]),
			"city":          strOf(d["city"]),
			"operator":      strOf(d["operator"]),
			"sessions":      toInt(d["sessions"], 0),
			"total_users":   toInt(d["total_users"], 0),
			"score":         toFloat(d["src_score"], 0),
			"score_own":     toInt(d["score"], 0),
			"speed_mbps":    toFloat(d["speed_mbps"], 0),
			"uptime_days":   toInt(d["uptime_days"], 0),
			"ips":           jsonLoad(strOf(d["ips"]), []any{}),
			"sources":       jsonLoad(strOf(d["sources"]), []any{}),
			"source_seen":   jsonLoad(strOf(d["source_seen"]), map[string]any{}),
			"first_seen":    strOf(d["first_seen"]),
			"last_seen":     strOf(d["last_seen"]),
			"last_changed":  strOf(d["last_changed"]),
			"last_ok":       strOf(d["last_ok"]),
			"last_probe_ts": strOf(d["last_probe_ts"]),
			"rtt_ms":        toInt(d["rtt_ms"], 0),
			"alive":         toInt(d["alive"], 0),
			"gp":            toInt(d["gp"], 0),
			"alive_ewma":    d["alive_ewma"],
			"streak":        toInt(d["streak"], 0),
			"flap":          toInt(d["flap"], 0),
			"probe_n":       toInt(d["probe_n"], 0),
			"probe_ok":      toInt(d["probe_ok"], 0),
			"prev_alive":    prevAlive(d["prev_alive"]),
			"fail_run":      toInt(d["fail_run"], 0),
			"sp_ewma":       d["sp_ewma"], "sp_n": toInt(d["sp_n"], 0),
			"sp_last": d["sp_last"], "sp_ts": strOf(d["sp_ts"]),
			"sp_fail": toInt(d["sp_fail"], 0),
			"q":       d["q"], "q_ip": strOf(d["q_ip"]), "q_ts": strOf(d["q_ts"]),
			"veto":  toInt(d["veto"], 0),
			"pc_ts": strOf(d["pc_ts"]), "pc_type": d["pc_type"], "pc_risk": d["pc_risk"],
			"sa_score": d["sa_score"], "sa_ts": strOf(d["sa_ts"]),
			"x4_vpn": toInt(d["x4_vpn"], 0), "x4_dc": toInt(d["x4_dc"], 0),
			"surv_ewma": d["surv_ewma"], "alive_long": toInt(d["alive_long"], 0),
			"surv_ts": strOf(d["surv_ts"]),
			"u_ok":    toInt(d["u_ok"], 0), "u_ewma": d["u_ewma"],
			"u_streak": toInt(d["u_streak"], 0), "u_flap": toInt(d["u_flap"], 0),
		}
		out.Set(host, node)
	}
	return out, rows.Err()
}

func prevAlive(v any) int64 {
	if v == nil {
		return -1
	}
	return toInt(v, -1)
}

// RunEntry is one runs-table row / stats trend entry.
type RunEntry struct {
	At        string   `json:"at"`
	DurationS float64  `json:"duration_s"`
	Added     int64    `json:"added"`
	Updated   int64    `json:"updated"`
	Unchanged int64    `json:"unchanged"`
	Missing   int64    `json:"missing"`
	Total     int64    `json:"total"`
	Alive     int64    `json:"alive"`
	Errors    []string `json:"errors"`
}

// InsertRun records the round and trims the table to the newest 200 rows.
func (d *DB) InsertRun(entry RunEntry) error {
	errText := strings.Join(entry.Errors, "; ")
	if _, err := d.sql.Exec(
		"INSERT INTO runs(at,duration_s,added,updated,unchanged,missing,total,alive,errors)"+
			" VALUES(?,?,?,?,?,?,?,?,?)",
		entry.At, entry.DurationS, entry.Added, entry.Updated, entry.Unchanged,
		entry.Missing, entry.Total, entry.Alive, errText); err != nil {
		return err
	}
	_, err := d.sql.Exec("DELETE FROM runs WHERE id NOT IN (SELECT id FROM runs ORDER BY id DESC LIMIT ?)", RunsInDB)
	return err
}

// LoadRuns returns the newest limit rows in chronological order.
func (d *DB) LoadRuns(limit int) ([]RunEntry, error) {
	rows, err := d.sql.Query("SELECT at,duration_s,added,updated,unchanged,missing,total,alive,errors"+
		" FROM runs ORDER BY id DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RunEntry{}
	for rows.Next() {
		var rawAt, rawDur, rawAdded, rawUpd, rawUnch, rawMiss, rawTotal, rawAlive, rawErr any
		if err := rows.Scan(&rawAt, &rawDur, &rawAdded, &rawUpd, &rawUnch,
			&rawMiss, &rawTotal, &rawAlive, &rawErr); err != nil {
			return nil, err
		}
		e := RunEntry{
			At: strOf(rawAt), DurationS: toFloat(rawDur, 0),
			Added: toInt(rawAdded, 0), Updated: toInt(rawUpd, 0),
			Unchanged: toInt(rawUnch, 0), Missing: toInt(rawMiss, 0),
			Total: toInt(rawTotal, 0), Alive: toInt(rawAlive, 0),
		}
		errText := strOf(rawErr)
		e.Errors = []string{}
		if errText != "" {
			for _, part := range strings.Split(errText, "; ") {
				if part != "" {
					e.Errors = append(e.Errors, part)
				}
			}
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// QualityRec is one quality-table row.
type QualityRec struct {
	Q    any
	TS   int64
	Scam any
	STS  int64
}

// LoadQuality reads the daemon-owned quality table.
func (d *DB) LoadQuality() (map[string]QualityRec, error) {
	rows, err := d.sql.Query("SELECT ip,q,ts,scam,sts FROM quality")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]QualityRec{}
	for rows.Next() {
		var ipRaw, qRaw, tsRaw, scam, stsRaw any
		if err := rows.Scan(&ipRaw, &qRaw, &tsRaw, &scam, &stsRaw); err != nil {
			return nil, err
		}
		ip := strOf(ipRaw)
		out[ip] = QualityRec{Q: jsonLoad(strOf(qRaw), nil), TS: toInt(tsRaw, 0),
			Scam: scam, STS: toInt(stsRaw, 0)}
	}
	return out, rows.Err()
}

// KVGet reads one kv row.
func (d *DB) KVGet(key string) (string, bool, error) {
	var value string
	err := d.sql.QueryRow("SELECT value FROM kv WHERE key=?", key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

// KVPut upserts one kv row.
func (d *DB) KVPut(key, value string) error {
	_, err := d.sql.Exec("INSERT INTO kv(key,value) VALUES(?,?)"+
		" ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value)
	return err
}

// CounterMeta returns today's daemon API counter (<prefix>:YYYY-MM-DD).
func (d *DB) CounterMeta(prefix string, now time.Time) (int64, error) {
	key := prefix + ":" + now.UTC().Format("2006-01-02")
	value, ok, err := d.KVGet(key)
	if err != nil || !ok || value == "" {
		return 0, err
	}
	v, ok := parseIntOK(value)
	if !ok {
		return 0, nil
	}
	return v, nil
}

// ImportNodesJSON does the one-time legacy nodes.json/history.json import.
func (d *DB) ImportNodesJSON(nodesPath, historyPath string, force bool) (int, error) {
	if !force {
		var value string
		err := d.sql.QueryRow("SELECT value FROM meta WHERE key='nodes_json_imported'").Scan(&value)
		if err == nil && value != "" {
			return 0, nil
		}
		if err != nil && err != sql.ErrNoRows {
			return 0, err
		}
	}
	store, err := readJSONFile(nodesPath)
	if err != nil && !os.IsNotExist(err) {
		// Python's load_json logs a warning and treats an unreadable/corrupt
		// legacy file as empty; it still records the one-time import marker.
		store = nil
	}
	count := 0
	if store != nil {
		if rawNodes, ok := store["nodes"].(map[string]any); ok {
			stmt := insertNodeSQL()
			hosts := make([]string, 0, len(rawNodes))
			for h := range rawNodes {
				hosts = append(hosts, h)
			}
			for _, h := range hosts {
				raw, ok := rawNodes[h].(map[string]any)
				if !ok {
					continue
				}
				if _, err := d.sql.Exec(stmt, nodeToRow(h, Node(raw))...); err != nil {
					return count, err
				}
				count++
			}
		}
	}
	var haveRuns int
	if err := d.sql.QueryRow("SELECT COUNT(*) FROM runs").Scan(&haveRuns); err != nil {
		return count, err
	}
	if haveRuns == 0 {
		history, herr := readJSONFile(historyPath)
		if herr == nil && history != nil {
			if runs, ok := history["runs"].([]any); ok {
				for _, raw := range runs {
					r, ok := raw.(map[string]any)
					if !ok {
						continue
					}
					if _, err := d.sql.Exec(
						"INSERT INTO runs(at,duration_s,added,updated,unchanged,missing,total,alive,errors)"+
							" VALUES(?,?,?,?,?,?,?,?,?)",
						strOf(r["at"]), toFloat(r["duration_s"], 0), toInt(r["added"], 0),
						toInt(r["updated"], 0), toInt(r["unchanged"], 0), toInt(r["missing"], 0),
						toInt(r["total"], 0), int64(0), ""); err != nil {
						return count, err
					}
				}
			}
		}
	}
	if _, err := d.sql.Exec("INSERT OR REPLACE INTO meta(key,value) VALUES('nodes_json_imported','1')"); err != nil {
		return count, err
	}
	return count, nil
}

func readJSONFile(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// CheckpointWAL trims the WAL at round end; a busy result keeps the WAL.
func (d *DB) CheckpointWAL() {
	if !strings.EqualFold(d.mode, "WAL") {
		return
	}
	for attempt := 1; attempt <= 2; attempt++ {
		_, _ = d.sql.Exec("PRAGMA busy_timeout=0")
		var busy, logPages, ckptPages int64
		err := d.sql.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logPages, &ckptPages)
		if err != nil {
			return
		}
		if busy != 0 && attempt == 1 {
			time.Sleep(2 * time.Second)
			continue
		}
		return
	}
}

// CountLive counts nodes with sessions > 0.
func CountLive(nodes *Nodes) int {
	n := 0
	for _, node := range nodes.m {
		if toInt(node["sessions"], 0) > 0 {
			n++
		}
	}
	return n
}

// CountWithPort counts nodes with a TCP or UDP port.
func CountWithPort(nodes *Nodes) int {
	n := 0
	for _, node := range nodes.m {
		if toInt(node["tcp_port"], 0) != 0 || toInt(node["udp_port"], 0) != 0 {
			n++
		}
	}
	return n
}
