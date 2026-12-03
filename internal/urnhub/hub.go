package urnhub

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/anton1615/proxy-pool-collection-go/internal/jsonfile"
	"github.com/anton1615/proxy-pool-collection-go/internal/store"
)

// Location is one entry of /network/provider-locations.
type Location struct {
	LocationID    any    `json:"location_id"`
	LocationType  string `json:"location_type"`
	CountryCode   string `json:"country_code"`
	Name          string `json:"name"`
	ProviderCount any    `json:"provider_count"`
}

// CC is the upper-case country code, falling back to the name like Python.
func (l Location) CC() string {
	cc := l.CountryCode
	if cc == "" {
		cc = l.Name
	}
	if cc == "" {
		cc = "?"
	}
	return strings.ToUpper(cc)
}

type pageProvider struct {
	ClientID string `json:"client_id"`
	Tier     any    `json:"tier"`
	BPS      any    `json:"estimated_bytes_per_second"`
	Location struct {
		City   string `json:"city"`
		Region string `json:"region"`
	} `json:"location"`
}

type upsertRow struct {
	clientID string
	cc       string
	city     string
	region   string
	tier     int64
	bps      int64
	ts       float64
}

// LoadSeedphrases reads speed-pool.txt then pool.txt, skipping blanks.
func LoadSeedphrases(cfg *Config) []string {
	var out []string
	for _, path := range []string{cfg.SpeedPoolPath, cfg.PoolPath} {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if line = strings.TrimSpace(line); line != "" {
				out = append(out, line)
			}
		}
	}
	return out
}

// Locations fetches the country list.
func Locations(ctx context.Context, api *API, jwt string) ([]Location, error) {
	doc, err := api.Call(ctx, jwt, "/network/provider-locations", nil, 60*time.Second)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(doc["locations"])
	if err != nil {
		return nil, err
	}
	var locs []Location
	if err := json.Unmarshal(raw, &locs); err != nil {
		return nil, err
	}
	return locs, nil
}

// PageCountry does the full re-page of one country and upserts every row.
func PageCountry(ctx context.Context, cfg *Config, db *store.DB, jwts *JwtPool, loc Location) (int, error) {
	cc := loc.CC()
	var rows []upsertRow
	n := 0
	backoffs := 0
	for {
		ids := make([]string, len(rows))
		for i, r := range rows {
			ids[i] = r.clientID
		}
		body := map[string]any{
			"specs":              []map[string]any{{"location_id": loc.LocationID}},
			"count":              cfg.Page,
			"exclude_client_ids": ids,
		}
		jwt, err := jwts.Get(ctx)
		if err != nil {
			return n, err
		}
		doc, err := jwts.api.Call(ctx, jwt, "/network/find-providers2", body, 60*time.Second)
		if herr, ok := err.(*HTTPError); ok && herr.Code == 429 && backoffs < cfg.BackoffsMax {
			backoffs++
			cfg.Log(fmt.Sprintf("  %s: 429, new account, backing off (%d/%d)", cc, backoffs, cfg.BackoffsMax))
			cfg.Sleep(10 * time.Second)
			continue
		}
		if err != nil {
			return n, err
		}
		backoffs = 0
		raw, err := json.Marshal(doc["providers"])
		if err != nil {
			return n, err
		}
		var providers []pageProvider
		if err := json.Unmarshal(raw, &providers); err != nil {
			return n, err
		}
		if len(providers) == 0 {
			break
		}
		before := len(rows)
		// Python uses time.time() with sub-second precision.
		now := float64(cfg.Now().UnixNano()) / 1e9
		for _, p := range providers {
			rows = append(rows, upsertRow{
				clientID: p.ClientID,
				cc:       cc,
				city:     p.Location.City,
				region:   p.Location.Region,
				tier:     toInt(p.Tier),
				bps:      toInt(p.BPS),
				ts:       now,
			})
		}
		n += len(providers)
		if n%500 < len(providers) {
			cfg.Log(fmt.Sprintf("  %s: %d paged so far", cc, n))
		}
		if len(rows) == before {
			cfg.Log(fmt.Sprintf("  %s: page added no new id, stopping", cc))
			break
		}
		if len(providers) < cfg.Page {
			break
		}
		cfg.Sleep(cfg.PageSleep)
	}
	if len(rows) > 0 {
		err := db.Do(func(conn *sql.DB) error {
			// One transaction per country, like Python's executemany + commit:
			// a commit per row rewrote ~8.5 KB of WAL for every provider.
			tx, err := conn.Begin()
			if err != nil {
				return err
			}
			defer tx.Rollback()
			stmt, err := tx.Prepare(upsertSQL)
			if err != nil {
				return err
			}
			defer stmt.Close()
			for _, r := range rows {
				if _, err := stmt.Exec(r.clientID, r.cc, r.city, r.region, r.tier, r.bps,
					r.ts, r.ts, r.ts); err != nil {
					return err
				}
			}
			return tx.Commit()
		})
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// OpenProvider is one element of hub-open.json.
type OpenProvider struct {
	ID     string   `json:"id"`
	CC     string   `json:"cc"`
	City   string   `json:"city"`
	Region string   `json:"region"`
	SP     *float64 `json:"sp"`
	Risk   *int64   `json:"risk"`
	Fail   int64    `json:"fail"`
	SPts   *int64   `json:"sp_ts"`
	IP     *string  `json:"ip"`
}

// OpenDoc is hub-open.json.
type OpenDoc struct {
	UpdatedAt float64        `json:"updated_at"`
	Providers []OpenProvider `json:"providers"`
}

// Publish writes the open set and applies the 50% shrink guard. It returns the
// number of providers published (or the retained previous count).
func Publish(ctx context.Context, cfg *Config, db *store.DB, roundStart float64) (int, error) {
	cfg.normalize()
	var rows []OpenProvider
	err := db.Do(func(conn *sql.DB) error {
		q := `SELECT p.client_id, p.cc, p.city, p.region, p.sp_ewma, e.risk,
		             p.sp_fail, p.sp_ts, p.exit_ip
		      FROM providers p LEFT JOIN exits e ON e.ip = p.exit_ip
		      WHERE p.last_seen > ? AND p.sp_fail < ?
		        AND (e.risk IS NULL OR e.risk < ?)
		      ORDER BY p.cc, p.sp_ewma DESC`
		res, err := conn.Query(q, roundStart-FreshWindow.Seconds(), cfg.DeadFails, cfg.RiskMax)
		if err != nil {
			return err
		}
		defer res.Close()
		for res.Next() {
			var (
				id, cc, city, region string
				sp                   sql.NullFloat64
				risk                 sql.NullInt64
				fail                 int64
				spTs                 sql.NullFloat64
				ip                   sql.NullString
			)
			if err := res.Scan(&id, &cc, &city, &region, &sp, &risk, &fail, &spTs, &ip); err != nil {
				return err
			}
			p := OpenProvider{ID: id, CC: cc, City: city, Region: region, Fail: fail}
			if sp.Valid {
				v := math.Round(sp.Float64*10) / 10
				p.SP = &v
			}
			if risk.Valid {
				v := risk.Int64
				p.Risk = &v
			}
			if spTs.Valid {
				v := int64(spTs.Float64)
				p.SPts = &v
			}
			if ip.Valid {
				v := ip.String
				p.IP = &v
			}
			rows = append(rows, p)
		}
		return res.Err()
	})
	if err != nil {
		return 0, err
	}

	prev := 0
	if raw, err := os.ReadFile(cfg.OpenPath); err == nil {
		var doc OpenDoc
		if json.Unmarshal(raw, &doc) == nil {
			prev = len(doc.Providers)
		}
	}
	if prev >= 50 && float64(len(rows)) < float64(prev)*cfg.ShrinkRatio {
		cfg.Log(fmt.Sprintf("publish: open set %d < 50%% of previous %d; keeping previous", len(rows), prev))
		return prev, nil
	}
	doc := OpenDoc{UpdatedAt: float64(cfg.Now().UnixNano()) / 1e9, Providers: rows}
	if doc.Providers == nil {
		doc.Providers = []OpenProvider{}
	}
	if err := jsonfile.WriteAtomic(cfg.OpenPath, doc, jsonfile.Options{Mode: 0o644}); err != nil {
		return 0, err
	}
	return len(rows), nil
}

// Stats summarizes one round.
type Stats struct {
	Locations int
	Fetched   int
	Total     int
	Online    int
	Open      int
	Wall      time.Duration
}

// OpenDB opens hub.sqlite with the Python schema and the plan's frozen
// journal posture follows the live hub: WAL + synchronous NORMAL. WAL is what
// lets urn-hub and urn-speed share the file without blocking each other; the
// file stays readable by the Python baseline.
func OpenDB(path string) (*store.DB, error) {
	db, err := store.Open(path, Schema)
	if err != nil {
		return nil, err
	}
	err = db.Do(func(conn *sql.DB) error {
		if _, err := conn.Exec("PRAGMA journal_mode=WAL"); err != nil {
			return err
		}
		_, err := conn.Exec("PRAGMA synchronous=NORMAL")
		return err
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// Round runs one full hub round (the systemd oneshot body).
func Round(ctx context.Context, cfg *Config) (Stats, error) {
	cfg.normalize()
	var st Stats
	seeds := LoadSeedphrases(cfg)
	if len(seeds) == 0 {
		return st, fmt.Errorf("urnhub: no seedphrases (pool.txt empty?)")
	}
	db, err := OpenDB(cfg.DBPath)
	if err != nil {
		return st, err
	}
	defer db.Close()

	start := cfg.Now()
	jwts, err := NewJwtPool(ctx, cfg, db, seeds)
	if err != nil {
		return st, err
	}
	jwt, err := jwts.Get(ctx)
	if err != nil {
		return st, err
	}
	locs, err := Locations(ctx, jwts.api, jwt)
	if err != nil {
		return st, err
	}
	var countries []Location
	for _, l := range locs {
		if l.LocationType == "country" && truthy(l.ProviderCount) {
			countries = append(countries, l)
		}
	}
	st.Locations = len(countries)
	cfg.Log(fmt.Sprintf("round: %d locations", len(countries)))
	sort.SliceStable(countries, func(i, j int) bool {
		return toInt(countries[i].ProviderCount) > toInt(countries[j].ProviderCount)
	})
	roundStart := float64(start.UnixNano()) / 1e9
	for _, loc := range countries {
		n, err := PageCountry(ctx, cfg, db, jwts, loc)
		st.Fetched += n
		if err != nil {
			cfg.Log(fmt.Sprintf("  %s: failed: %v", loc.CC(), err))
			continue
		}
		if n > 0 {
			cfg.Log(fmt.Sprintf("  %s: %d online (%d registered)", loc.CC(), n, toInt(loc.ProviderCount)))
		}
	}
	openN, err := Publish(ctx, cfg, db, roundStart)
	if err != nil {
		return st, err
	}
	st.Open = openN
	err = db.Do(func(conn *sql.DB) error {
		if err := conn.QueryRow("SELECT COUNT(*) FROM providers").Scan(&st.Total); err != nil {
			return err
		}
		if err := conn.QueryRow("SELECT COUNT(*) FROM providers WHERE last_seen > ?",
			roundStart-FreshWindow.Seconds()).Scan(&st.Online); err != nil {
			return err
		}
		now := float64(cfg.Now().UnixNano()) / 1e9
		_, err := conn.Exec("INSERT INTO runs VALUES(?,?,?,?,?,?)",
			now, now-roundStart, st.Fetched, st.Total, st.Online, st.Open)
		return err
	})
	if err != nil {
		return st, err
	}
	st.Wall = cfg.Now().Sub(start)
	cfg.Log(fmt.Sprintf("round done: fetched %d, db %d, online %d, open %d, wall %.0fs",
		st.Fetched, st.Total, st.Online, st.Open, st.Wall.Seconds()))
	return st, nil
}
