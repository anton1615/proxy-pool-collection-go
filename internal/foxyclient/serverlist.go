package foxyclient

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const remoteSettingsURL = "https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/vpn-serverlist/records"

type protocol struct {
	Name     string `json:"name"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Scheme   string `json:"scheme"`
	Template string `json:"templateString"`
}

type server struct {
	Hostname    string     `json:"hostname"`
	Port        int        `json:"port"`
	Quarantined bool       `json:"quarantined"`
	Protocols   []protocol `json:"protocols"`
}

type city struct {
	Name    string   `json:"name"`
	Code    string   `json:"code"`
	Servers []server `json:"servers"`
}

type country struct {
	Name   string `json:"name"`
	Code   string `json:"code"`
	Cities []city `json:"cities"`
}

type proxyCandidate struct {
	Host        string
	Port        int
	CountryCode string
	CountryName string
	CityCode    string
}

func (c proxyCandidate) authority() string {
	return net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
}

func connectTarget(s server) (string, int, bool) {
	for _, p := range s.Protocols {
		if p.Name == "connect" {
			host := p.Host
			if host == "" {
				host = s.Hostname
			}
			port := p.Port
			if port == 0 {
				port = s.Port
			}
			return host, port, true
		}
	}
	if len(s.Protocols) == 0 {
		return s.Hostname, s.Port, true
	}
	return "", 0, false
}

func (cp *controlPlane) fetchServerList(ctx context.Context) ([]country, error) {
	resp, err := cp.do(ctx, http.MethodGet, remoteSettingsURL, nil, nil)
	if err != nil {
		return nil, err
	}
	if resp.Status != http.StatusOK {
		return nil, fmt.Errorf("server list: HTTP %d", resp.Status)
	}
	var body struct {
		Data []struct {
			Country *country `json:"country"`
			country
		} `json:"data"`
	}
	if err := json.Unmarshal(resp.Body, &body); err != nil {
		return nil, fmt.Errorf("server list: %w", err)
	}
	var out []country
	for _, rec := range body.Data {
		c := rec.country
		if rec.Country != nil {
			c = *rec.Country
		}
		if c.Code != "" && len(c.Cities) > 0 {
			out = append(out, c)
		}
	}
	return out, nil
}

// ServerListServer is one server of the Remote Settings VPN list, as the
// pool's /list-servers route reports it.
type ServerListServer struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	City        string `json:"city"`
	Quarantined bool   `json:"quarantined"`
}

// ServerListEntry is one country of the Remote Settings VPN list.
type ServerListEntry struct {
	Name    string             `json:"name"`
	Servers []ServerListServer `json:"servers"`
}

// FetchServerList returns the Remote Settings VPN server list keyed by
// country code.
func FetchServerList(ctx context.Context) (map[string]ServerListEntry, error) {
	cp, err := newControlPlane(Config{APITimeout: 30 * time.Second})
	if err != nil {
		return nil, err
	}
	countries, err := cp.fetchServerList(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]ServerListEntry, len(countries))
	for _, c := range countries {
		entry := ServerListEntry{Name: c.Name, Servers: []ServerListServer{}}
		for _, cy := range c.Cities {
			for _, s := range cy.Servers {
				entry.Servers = append(entry.Servers, ServerListServer{
					Host: s.Hostname, Port: s.Port, City: cy.Code, Quarantined: s.Quarantined})
			}
		}
		out[c.Code] = entry
	}
	return out, nil
}

func candidatesForCountry(countries []country, code string) []proxyCandidate {
	var out []proxyCandidate
	for _, c := range countries {
		if !strings.EqualFold(c.Code, code) {
			continue
		}
		for _, ct := range c.Cities {
			for _, srv := range ct.Servers {
				if srv.Quarantined {
					continue
				}
				host, port, ok := connectTarget(srv)
				if !ok {
					continue
				}
				out = append(out, proxyCandidate{Host: host, Port: port, CountryCode: c.Code, CountryName: c.Name, CityCode: ct.Code})
			}
		}
	}
	return out
}

func availableCountryCodes(countries []country) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range countries {
		if len(c.Cities) == 0 || c.Code == "" || seen[c.Code] {
			continue
		}
		seen[c.Code] = true
		out = append(out, c.Code)
	}
	return out
}

func parseHostPort(value, flagName string) (string, int, error) {
	var host, portStr string
	if strings.HasPrefix(value, "[") {
		end := strings.Index(value, "]")
		if end == -1 || !strings.HasPrefix(value[end+1:], ":") {
			return "", 0, fmt.Errorf("invalid %s value %q, expected host:port or [ipv6]:port", flagName, value)
		}
		host, portStr = value[1:end], value[end+2:]
	} else {
		idx := strings.LastIndex(value, ":")
		if idx <= 0 {
			return "", 0, fmt.Errorf("invalid %s value %q, expected host:port", flagName, value)
		}
		host, portStr = value[:idx], value[idx+1:]
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("invalid %s value %q, expected host:port", flagName, value)
	}
	return host, port, nil
}

func randomCandidate(list []proxyCandidate) (proxyCandidate, error) {
	if len(list) == 0 {
		return proxyCandidate{}, fmt.Errorf("no candidates")
	}
	return list[rand.IntN(len(list))], nil
}
