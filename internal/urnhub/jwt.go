package urnhub

import (
	"context"
	"database/sql"
	"encoding/json"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/anton1615/proxy-pool-collection-go/internal/store"
)

const (
	jwtCacheKey   = "jwt_cache"
	jwtTTL        = 29 * 24 * time.Hour
	jwtMargin     = 5 * time.Minute
	maxCacheHolds = 2000
	cacheTrim     = 500
)

type jwtEntry struct {
	token string
	exp   float64
}

// JwtPool caches one login per seedphrase in the hub meta table so every page
// and backoff can take a random account without re-authenticating.
type JwtPool struct {
	api   *API
	db    *store.DB
	seeds []string
	now   func() time.Time
	rnd   *rand.Rand

	mu    sync.Mutex
	cache map[string]jwtEntry
	order []string
}

// NewJwtPool loads the cached logins from meta.
func NewJwtPool(ctx context.Context, cfg *Config, db *store.DB, seeds []string) (*JwtPool, error) {
	p := &JwtPool{
		api:   NewAPI(cfg.APIBase, cfg.HTTP),
		db:    db,
		seeds: seeds,
		now:   cfg.Now,
		rnd:   rand.New(rand.NewPCG(uint64(cfg.Now().UnixNano()), 0x9e3779b97f4a7c15)),
		cache: map[string]jwtEntry{},
	}
	err := db.Do(func(conn *sql.DB) error {
		var raw string
		err := conn.QueryRow("SELECT value FROM meta WHERE key=?", jwtCacheKey).Scan(&raw)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		var doc map[string][]json.RawMessage
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			return nil // a corrupt cache is treated as empty, like Python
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
			p.cache[seed] = jwtEntry{token: tok, exp: exp}
			p.order = append(p.order, seed)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return p, err
}

// Get returns a live JWT, re-authenticating a random seed as needed.
func (p *JwtPool) Get(ctx context.Context) (string, error) {
	perm := p.rnd.Perm(len(p.seeds))
	for _, idx := range perm {
		seed := p.seeds[idx]
		p.mu.Lock()
		ent, ok := p.cache[seed]
		p.mu.Unlock()
		if ok && ent.exp > float64(p.now().Unix())+jwtMargin.Seconds() {
			return ent.token, nil
		}
		jwt, err := p.api.Login(ctx, seed)
		if err != nil {
			continue
		}
		p.mu.Lock()
		if _, seen := p.cache[seed]; !seen {
			p.order = append(p.order, seed)
		}
		p.cache[seed] = jwtEntry{token: jwt, exp: float64(p.now().Add(jwtTTL).Unix())}
		if len(p.cache) > maxCacheHolds {
			for _, old := range p.order[:cacheTrim] {
				delete(p.cache, old)
			}
			p.order = append([]string(nil), p.order[cacheTrim:]...)
		}
		p.mu.Unlock()
		if err := p.save(); err != nil {
			return "", err
		}
		return jwt, nil
	}
	return "", ErrNoAccount
}

// save persists the cache in Python's shape: seed -> [jwt, exp].
func (p *JwtPool) save() error {
	p.mu.Lock()
	doc := make(map[string][2]any, len(p.cache))
	for seed, ent := range p.cache {
		doc[seed] = [2]any{ent.token, ent.exp}
	}
	p.mu.Unlock()
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return p.db.Do(func(conn *sql.DB) error {
		_, err := conn.Exec(
			"INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
			jwtCacheKey, string(raw))
		return err
	})
}
