package urnspeed

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"

	"github.com/anton1615/proxy-pool-collection-go/internal/store"
)

// ErrNoAccount mirrors LoginRejected: every candidate was skipped or rejected.
var ErrNoAccount = errors.New("urnspeed: no usable account")

type accounts struct {
	cfg   *Config
	db    *store.DB
	sess  *sessions
	seeds []string

	mu         sync.Mutex
	skipped    map[string]bool
	sinceCheck int
}

func newAccounts(cfg *Config, db *store.DB, sess *sessions) *accounts {
	return &accounts{
		cfg:     cfg,
		db:      db,
		sess:    sess,
		seeds:   loadSeedphrases(cfg),
		skipped: map[string]bool{},
	}
}

// pick tries up to 20 shuffled candidates: dedicated speed accounts first,
// then urn-pool's free accounts.
func (a *accounts) pick(ctx context.Context) (string, string, error) {
	free := poolFreeSeeds(a.cfg)
	a.mu.Lock()
	skipped := make(map[string]bool, len(a.skipped))
	for k, v := range a.skipped {
		skipped[k] = v
	}
	a.mu.Unlock()
	cands := make([]string, 0, len(a.seeds)+len(free))
	for _, s := range a.seeds {
		if !skipped[s] {
			cands = append(cands, s)
		}
	}
	for _, s := range free {
		if !skipped[s] {
			cands = append(cands, s)
		}
	}
	rand.Shuffle(len(cands), func(i, j int) { cands[i], cands[j] = cands[j], cands[i] })
	if len(cands) > 20 {
		cands = cands[:20]
	}
	for _, seed := range cands {
		jwt, err := a.sess.login(ctx, seed)
		if err != nil {
			a.skip(seed)
			continue
		}
		a.mu.Lock()
		a.sinceCheck++
		check := a.sinceCheck >= 10
		if check {
			a.sinceCheck = 0
		}
		a.mu.Unlock()
		if check {
			if left, err := a.balance(ctx, jwt); err == nil && left < a.cfg.MinQuota {
				a.skip(seed)
				continue
			}
		}
		return seed, jwt, nil
	}
	return "", "", ErrNoAccount
}

func (a *accounts) skip(seed string) {
	a.mu.Lock()
	a.skipped[seed] = true
	a.mu.Unlock()
}

func (a *accounts) balance(ctx context.Context, jwt string) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.APIBase+"/subscription/balance", nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	resp, err := a.cfg.HTTP.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, errors.New("urnspeed: balance HTTP " + resp.Status)
	}
	var out struct {
		Balance json.Number `json:"balance_byte_count"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return 0, err
	}
	n, err := out.Balance.Int64()
	if err != nil {
		// JSON may hold a float or a quoted number.
		if f, ferr := out.Balance.Float64(); ferr == nil {
			return int64(f), nil
		}
		return 0, err
	}
	return n, nil
}

// pickDue returns the next batch of providers that are in the latest hub round
// and not cooling down after failMax consecutive dead dials.
func pickDue(db *store.DB, n int, now time.Time, slack time.Duration, failMax int, cooldown time.Duration) ([]string, error) {
	var out []string
	err := db.Do(func(conn *sql.DB) error {
		var ref sql.NullFloat64
		if err := conn.QueryRow("SELECT MAX(last_seen) FROM providers").Scan(&ref); err != nil {
			return err
		}
		base := ref.Float64
		if !ref.Valid {
			base = float64(now.UnixNano()) / 1e9
		}
		rows, err := conn.Query(
			`SELECT client_id FROM providers
			 WHERE last_seen > ?
			 AND NOT (sp_fail >= ? AND sp_ts > ?)
			 ORDER BY CASE WHEN sp_ts IS NULL THEN 0 ELSE 1 END, sp_ts ASC
			 LIMIT ?`,
			base-slack.Seconds(), failMax, float64(now.Add(-cooldown).UnixNano())/1e9, n)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	return out, err
}
