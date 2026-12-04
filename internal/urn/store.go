package urn

import (
	"crypto/sha1"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/anton1615/proxy-pool-collection-go/internal/portalloc"
	sqlstore "github.com/anton1615/proxy-pool-collection-go/internal/store"
)

// Account is one pool.txt seedphrase and its quota bookkeeping.
type Account struct {
	Token       string
	NetworkID   string
	NetworkName string
	QuotaMax    int64
	QuotaLeft   int64
	QuotaReset  string
	State       string
	AssignedTo  string
}

// Instance is one registered client. The front and backend are runtime-only;
// the other fields mirror the instances table.
type Instance struct {
	UID          string
	PublicPort   int
	InternalPort int
	Country      string
	Proxy        string
	Tokens       []string
	CreatedAt    float64
	RotatedAt    float64

	front   *Front
	backend *backend
	// parked is an idle adapter stopped on purpose; the next connection
	// restarts it. wakeAt (epoch seconds) spaces failed restarts. Both are
	// guarded by manager.mu.
	parked bool
	wakeAt float64
}

// cooldownEntry is one row of the cooldown ledger.
type cooldownEntry struct {
	Target string
	IP     string
	HasIP  bool
	Prefix int
	HasPfx bool
	Until  float64
}

type jwtRecord struct {
	ByJWT     string  `json:"by_jwt"`
	ExpiresAt float64 `json:"expires_at"`
}

// urnStore wraps the shared single-writer sqlite actor. Every method runs on
// the actor goroutine, so callers never see the handle.
type urnStore struct {
	db    *sqlstore.DB
	ports *portalloc.Allocator
}

func openStore(path string) (*urnStore, error) {
	db, err := sqlstore.Open(path, schemaSQL)
	if err != nil {
		return nil, err
	}
	return &urnStore{db: db, ports: &portalloc.Allocator{Counter: db}}, nil
}

func (s *urnStore) Close() error { return s.db.Close() }

func (s *urnStore) nextPort(key string, base int) (int, error) {
	return s.ports.Allocate(key, base)
}

func (s *urnStore) accounts() ([]Account, error) {
	var out []Account
	err := s.db.Do(func(db *sql.DB) error {
		rows, err := db.Query(`SELECT token, network_id, network_name, quota_max,
			quota_left, quota_reset, state, assigned_to FROM accounts`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a Account
			if err := rows.Scan(&a.Token, &a.NetworkID, &a.NetworkName, &a.QuotaMax,
				&a.QuotaLeft, &a.QuotaReset, &a.State, &a.AssignedTo); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

func (s *urnStore) upsertAccount(a Account) error {
	return s.db.Do(func(db *sql.DB) error {
		_, err := db.Exec(
			`INSERT INTO accounts(token,network_id,network_name,quota_max,quota_left,quota_reset,state,assigned_to)
			 VALUES(?,?,?,?,?,?,?,?)
			 ON CONFLICT(token) DO UPDATE SET network_id=excluded.network_id, network_name=excluded.network_name`,
			a.Token, a.NetworkID, a.NetworkName, a.QuotaMax, a.QuotaLeft,
			a.QuotaReset, a.State, a.AssignedTo)
		return err
	})
}

func (s *urnStore) setAccountState(token, state, assignedTo string) error {
	return s.db.Do(func(db *sql.DB) error {
		_, err := db.Exec(`UPDATE accounts SET state=?, assigned_to=? WHERE token=?`,
			state, assignedTo, token)
		return err
	})
}

// setAccountQuota also revives a previously dead account when the probe shows
// quota left, exactly like the live SQL CASE.
func (s *urnStore) setAccountQuota(token string, quotaMax, quotaLeft int64, reset string) error {
	return s.db.Do(func(db *sql.DB) error {
		_, err := db.Exec(
			`UPDATE accounts SET quota_max=?, quota_left=?, quota_reset=?,
			 state=CASE WHEN ?<=0 THEN 'dead' WHEN state='dead' THEN 'free' ELSE state END WHERE token=?`,
			quotaMax, quotaLeft, reset, quotaLeft, token)
		return err
	})
}

func (s *urnStore) instances() ([]Instance, error) {
	var out []Instance
	err := s.db.Do(func(db *sql.DB) error {
		rows, err := db.Query(`SELECT uid, public_port, internal_port, country, proxy,
			tokens, created_at, rotated_at FROM instances`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var inst Instance
			var tokens string
			if err := rows.Scan(&inst.UID, &inst.PublicPort, &inst.InternalPort,
				&inst.Country, &inst.Proxy, &tokens, &inst.CreatedAt, &inst.RotatedAt); err != nil {
				return err
			}
			if err := json.Unmarshal([]byte(tokens), &inst.Tokens); err != nil {
				return fmt.Errorf("instance %s tokens: %w", inst.UID, err)
			}
			if inst.Tokens == nil {
				inst.Tokens = []string{}
			}
			out = append(out, inst)
		}
		return rows.Err()
	})
	return out, err
}

func (s *urnStore) instance(uid string) (*Instance, error) {
	var inst Instance
	var tokens string
	var found bool
	err := s.db.Do(func(db *sql.DB) error {
		err := db.QueryRow(`SELECT uid, public_port, internal_port, country, proxy,
			tokens, created_at, rotated_at FROM instances WHERE uid=?`, uid).
			Scan(&inst.UID, &inst.PublicPort, &inst.InternalPort, &inst.Country,
				&inst.Proxy, &tokens, &inst.CreatedAt, &inst.RotatedAt)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		return json.Unmarshal([]byte(tokens), &inst.Tokens)
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	if inst.Tokens == nil {
		inst.Tokens = []string{}
	}
	return &inst, nil
}

func (s *urnStore) putInstance(inst *Instance) error {
	tokens, err := json.Marshal(inst.Tokens)
	if err != nil {
		return err
	}
	uid := inst.UID
	publicPort := inst.PublicPort
	internalPort := inst.InternalPort
	country, proxy := inst.Country, inst.Proxy
	createdAt, rotatedAt := inst.CreatedAt, inst.RotatedAt
	return s.db.Do(func(db *sql.DB) error {
		_, err := db.Exec(
			`INSERT INTO instances(uid,public_port,internal_port,country,proxy,tokens,created_at,rotated_at)
			 VALUES(?,?,?,?,?,?,?,?)
			 ON CONFLICT(uid) DO UPDATE SET public_port=excluded.public_port,
			 internal_port=excluded.internal_port, country=excluded.country,
			 proxy=excluded.proxy, tokens=excluded.tokens,
			 created_at=excluded.created_at, rotated_at=excluded.rotated_at`,
			uid, publicPort, internalPort, country, proxy, string(tokens), createdAt, rotatedAt)
		return err
	})
}

func (s *urnStore) deleteInstance(uid string) error {
	return s.db.Do(func(db *sql.DB) error {
		_, err := db.Exec(`DELETE FROM instances WHERE uid=?`, uid)
		return err
	})
}

func (s *urnStore) cooldowns(uid string, now float64) ([]cooldownEntry, error) {
	var out []cooldownEntry
	err := s.db.Do(func(db *sql.DB) error {
		rows, err := db.Query(`SELECT target, ip, prefix, until FROM cooldown
			WHERE uid=? AND until>?`, uid, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e cooldownEntry
			var ip sql.NullString
			var prefix sql.NullInt64
			if err := rows.Scan(&e.Target, &ip, &prefix, &e.Until); err != nil {
				return err
			}
			e.IP, e.HasIP = ip.String, ip.Valid
			e.Prefix, e.HasPfx = int(prefix.Int64), prefix.Valid
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

func (s *urnStore) putCooldown(uid, target string, ip *string, prefix *int, until, now float64) error {
	return s.db.Do(func(db *sql.DB) error {
		if _, err := db.Exec(`DELETE FROM cooldown WHERE until<=?`, now); err != nil {
			return err
		}
		var ipVal any
		if ip != nil {
			ipVal = *ip
		}
		var prefixVal any
		if prefix != nil {
			prefixVal = *prefix
		}
		_, err := db.Exec(
			`INSERT INTO cooldown(uid,target,ip,prefix,until) VALUES(?,?,?,?,?)
			 ON CONFLICT(uid,target) DO UPDATE SET ip=excluded.ip,
			 prefix=excluded.prefix, until=excluded.until`,
			uid, target, ipVal, prefixVal, until)
		return err
	})
}

func jwtKey(token string) string {
	sum := sha1.Sum([]byte(token))
	return "jwt:" + hex.EncodeToString(sum[:])
}

// getJWT reads a persisted login result. The live wrapper keeps this cache in
// memory only; persisting it in meta avoids burning the address-level login
// quota after a restart.
func (s *urnStore) getJWT(token string) (jwtRecord, bool, error) {
	var rec jwtRecord
	var found bool
	err := s.db.Do(func(db *sql.DB) error {
		var raw string
		err := db.QueryRow(`SELECT value FROM meta WHERE key=?`, jwtKey(token)).Scan(&raw)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(raw), &rec); err != nil {
			return nil // a corrupt cache entry is a miss, not a failure
		}
		found = rec.ByJWT != ""
		return nil
	})
	return rec, found, err
}

func (s *urnStore) putJWT(token string, rec jwtRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return s.db.Do(func(db *sql.DB) error {
		_, err := db.Exec(`INSERT INTO meta(key,value) VALUES(?,?)
			ON CONFLICT(key) DO UPDATE SET value=excluded.value`, jwtKey(token), string(raw))
		return err
	})
}
