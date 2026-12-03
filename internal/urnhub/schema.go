package urnhub

// Schema is the exact hub.sqlite schema from urn-hub.py. urn-speed.py creates
// the same providers/exits/meta tables and only omits runs.
const Schema = `
CREATE TABLE IF NOT EXISTS providers(
  client_id TEXT PRIMARY KEY,
  cc TEXT NOT NULL,
  city TEXT DEFAULT '',
  region TEXT DEFAULT '',
  tier INTEGER DEFAULT 0,
  bps INTEGER DEFAULT 0,
  first_seen REAL,
  last_seen REAL,
  last_changed REAL,
  sp_ewma REAL, sp_n INTEGER DEFAULT 0, sp_last REAL,
  sp_ts REAL, sp_fail INTEGER DEFAULT 0,
  u_ok INTEGER DEFAULT 0, alive INTEGER DEFAULT 0,
  rtt_ms REAL, exit_ip TEXT);
CREATE INDEX IF NOT EXISTS idx_prov_due ON providers(sp_ts);
CREATE INDEX IF NOT EXISTS idx_prov_cc ON providers(cc);
CREATE TABLE IF NOT EXISTS exits(
  ip TEXT PRIMARY KEY, cc TEXT, isp TEXT, org TEXT, risk INTEGER, ts REAL);
CREATE TABLE IF NOT EXISTS runs(
  ts REAL PRIMARY KEY, wall REAL, fetched INTEGER, total INTEGER,
  online INTEGER, open_n INTEGER);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
`

// upsertSQL matches UPSERT in urn-hub.py.
const upsertSQL = `
INSERT INTO providers(client_id, cc, city, region, tier, bps,
                      first_seen, last_seen, last_changed)
VALUES(?,?,?,?,?,?,?, ?, ?)
ON CONFLICT(client_id) DO UPDATE SET
  cc=excluded.cc, tier=excluded.tier, bps=excluded.bps,
  last_seen=excluded.last_seen,
  last_changed=CASE WHEN providers.city<>excluded.city
                     OR providers.region<>excluded.region
                     OR providers.tier<>excluded.tier
                    THEN excluded.last_seen ELSE providers.last_changed END,
  city=excluded.city, region=excluded.region
`
