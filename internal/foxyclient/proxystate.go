package foxyclient

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type persistedProxy struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	CountryCode         string `json:"country_code"`
	CountryName         string `json:"country_name"`
	CityCode            string `json:"city_code"`
	ConsecutiveFailures int    `json:"consecutive_failures"`
}

type proxyStateStore struct{ path string }

func (s *proxyStateStore) load() (*persistedProxy, bool) {
	if s.path == "" {
		return nil, false
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return nil, false
	}
	var p persistedProxy
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, false
	}
	return &p, true
}

func (s *proxyStateStore) save(c proxyCandidate) error {
	if s.path == "" {
		return nil
	}
	payload := persistedProxy{Host: c.Host, Port: c.Port, CountryCode: c.CountryCode, CountryName: c.CountryName, CityCode: c.CityCode}
	return writeJSONAtomic(s.path, payload, true)
}

// recordFailure bumps the persisted failure count; at 3 the state file is
// removed so the next restart picks a fresh server instead of retrying a dead
// one forever.
func (s *proxyStateStore) recordFailure() (int, bool) {
	if s.path == "" {
		return 0, false
	}
	p, ok := s.load()
	if !ok {
		return 0, false
	}
	p.ConsecutiveFailures++
	if p.ConsecutiveFailures >= 3 {
		_ = os.Remove(s.path)
		return p.ConsecutiveFailures, true
	}
	if err := writeJSONAtomic(s.path, p, true); err != nil {
		return p.ConsecutiveFailures, false
	}
	return p.ConsecutiveFailures, false
}

func resolveProxy(countries []country, explicit, countryCode string, store *proxyStateStore) (proxyCandidate, bool, error) {
	if explicit != "" {
		host, port, err := parseHostPort(explicit, "--proxy")
		if err != nil {
			return proxyCandidate{}, false, err
		}
		return proxyCandidate{Host: host, Port: port, CountryCode: countryCode}, false, nil
	}
	if store != nil && countryCode == "" {
		if p, ok := store.load(); ok {
			return proxyCandidate{Host: p.Host, Port: p.Port, CountryCode: p.CountryCode, CountryName: p.CountryName, CityCode: p.CityCode}, true, nil
		}
	}
	codes := availableCountryCodes(countries)
	var candidates []proxyCandidate
	switch {
	case countryCode != "":
		candidates = candidatesForCountry(countries, countryCode)
		if len(candidates) == 0 {
			return proxyCandidate{}, false, fmt.Errorf("no available servers for country %q (available: %s)", countryCode, joinCodes(codes))
		}
	default:
		recommended := ""
		for _, code := range codes {
			if code == "REC" || code == "rec" {
				recommended = code
				break
			}
		}
		switch {
		case recommended != "":
			candidates = candidatesForCountry(countries, recommended)
			if len(candidates) == 0 {
				return proxyCandidate{}, false, fmt.Errorf("no available servers for the recommended %q country", recommended)
			}
		case len(codes) > 1:
			return proxyCandidate{}, false, fmt.Errorf("multiple countries available, specify --country (available: %s)", joinCodes(codes))
		case len(codes) == 0:
			return proxyCandidate{}, false, fmt.Errorf("no countries available in server list")
		default:
			candidates = candidatesForCountry(countries, codes[0])
			if len(candidates) == 0 {
				return proxyCandidate{}, false, fmt.Errorf("no available servers for the only available country %q", codes[0])
			}
		}
	}
	chosen, err := randomCandidate(candidates)
	if err != nil {
		return proxyCandidate{}, false, err
	}
	if store != nil {
		_ = store.save(chosen)
	}
	return chosen, false, nil
}

func joinCodes(codes []string) string {
	out := ""
	for i, c := range codes {
		if i > 0 {
			out += ", "
		}
		out += c
	}
	return out
}

func writeJSONAtomic(path string, v any, indent bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var data []byte
	var err error
	if indent {
		data, err = json.MarshalIndent(v, "", "  ")
	} else {
		data, err = json.Marshal(v)
	}
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}
