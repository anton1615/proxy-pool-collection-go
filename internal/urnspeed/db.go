package urnspeed

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"sync"
	"time"

	"github.com/anton1615/proxy-pool-collection-go/internal/store"
	"github.com/anton1615/proxy-pool-collection-go/internal/urnhub"
)

func metaGet(db *store.DB, key string) (string, bool, error) {
	var val string
	err := db.Do(func(conn *sql.DB) error {
		return conn.QueryRow("SELECT value FROM meta WHERE key=?", key).Scan(&val)
	})
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

func metaSet(db *store.DB, key, value string) error {
	return db.Do(func(conn *sql.DB) error {
		_, err := conn.Exec(
			"INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
			key, value)
		return err
	})
}

type session struct {
	token string
	exp   float64
}

// sessions is the shared jwt_cache (meta key "jwt_cache", seed -> [jwt, exp]).
type sessions struct {
	db  *store.DB
	api *urnhub.API
	now func() time.Time

	mu    sync.Mutex
	cache map[string]session
	order []string
}

func loadSessions(cfg *Config, db *store.DB) *sessions {
	s := &sessions{
		db:    db,
		api:   urnhub.NewAPI(cfg.APIBase, cfg.HTTP),
		now:   cfg.Now,
		cache: map[string]session{},
	}
	raw, ok, err := metaGet(db, "jwt_cache")
	if err != nil || !ok {
		return s
	}
	var doc map[string][]json.RawMessage
	if json.Unmarshal([]byte(raw), &doc) != nil {
		return s
	}
	for seed, pair := range doc {
		if len(pair) != 2 {
			continue
		}
		var tok string
		var exp float64
		if json.Unmarshal(pair[0], &tok) != nil || json.Unmarshal(pair[1], &exp) != nil {
			continue
		}
		s.cache[seed] = session{token: tok, exp: exp}
		s.order = append(s.order, seed)
	}
	return s
}

// login returns a cached by_jwt or logs the seed in, like urn-speed.login.
func (s *sessions) login(ctx context.Context, seed string) (string, error) {
	s.mu.Lock()
	ent, ok := s.cache[seed]
	s.mu.Unlock()
	if ok && ent.exp > float64(s.now().Unix())+300 {
		return ent.token, nil
	}
	jwt, err := s.api.Login(ctx, seed)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	if _, seen := s.cache[seed]; !seen {
		s.order = append(s.order, seed)
	}
	s.cache[seed] = session{token: jwt, exp: float64(s.now().Add(29 * 24 * time.Hour).Unix())}
	s.mu.Unlock()
	return jwt, nil
}

// save persists the cache, trimming the oldest 500 when it exceeds 2000.
func (s *sessions) save() error {
	s.mu.Lock()
	if len(s.cache) > 2000 {
		for _, old := range s.order[:500] {
			delete(s.cache, old)
		}
		s.order = append([]string(nil), s.order[500:]...)
	}
	doc := make(map[string][2]any, len(s.cache))
	for seed, ent := range s.cache {
		doc[seed] = [2]any{ent.token, ent.exp}
	}
	s.mu.Unlock()
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return metaSet(s.db, "jwt_cache", string(raw))
}

// poolFreeSeeds reads urn-pool's register DB read-only for free accounts with
// quota left. Any error is ignored, exactly like the Python probe.
func poolFreeSeeds(cfg *Config) []string {
	conn, err := openPoolReadOnly(cfg.PoolDBPath)
	if err != nil {
		return nil
	}
	defer conn.Close()
	rows, err := conn.Query(
		"SELECT token FROM accounts WHERE state='free' AND quota_left >= ?", cfg.MinQuota)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var tok string
		if rows.Scan(&tok) == nil {
			out = append(out, tok)
		}
	}
	return out
}

// openPoolReadOnly opens the pool DB with sqlite's mode=ro URI.
func openPoolReadOnly(path string) (*sql.DB, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// loadSeedphrases reads speed-pool.txt then pool.txt.
func loadSeedphrases(cfg *Config) []string {
	return urnhub.LoadSeedphrases(&urnhub.Config{
		PoolPath: cfg.PoolPath, SpeedPoolPath: cfg.SpeedPoolPath,
	})
}
