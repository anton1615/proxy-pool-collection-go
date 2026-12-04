// Package poolcfg reads the one config file the pool roles share.
package poolcfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// Path is the config file every pool role reads; PPC_POOLS_CONFIG overrides it.
func Path() string {
	if v := os.Getenv("PPC_POOLS_CONFIG"); v != "" {
		return v
	}
	return "/etc/ppc/pools.json"
}

// LazyStart reports whether pool parks its idle backends. The file's
// "lazy_start" object maps a pool id (foxy, urn, ws, adguard) to true or
// false; a missing file or key means on. Anything else in the file is an
// error: a typo must not flip the switch silently.
func LazyStart(pool string) (bool, error) {
	path := Path()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	var cfg struct {
		LazyStart map[string]bool `json:"lazy_start"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	for id := range cfg.LazyStart {
		if id != "foxy" && id != "urn" && id != "ws" && id != "adguard" {
			return false, fmt.Errorf("%s: lazy_start: unknown pool %q", path, id)
		}
	}
	on, ok := cfg.LazyStart[pool]
	if !ok {
		return true, nil
	}
	return on, nil
}
