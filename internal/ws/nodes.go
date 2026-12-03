package ws

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

// Node is one free Windscribe endpoint.
type Node struct {
	Country  string `json:"country"`
	Hostname string `json:"hostname"`
	IP       string `json:"ip"`
}

type serverList struct {
	Data []struct {
		Name      string `json:"name"`
		ShortName string `json:"short_name"`
		Nodes     []struct {
			Hostname string `json:"hostname"`
			IP       string `json:"ip"`
			ProOnly  bool   `json:"pro_only"`
		} `json:"nodes"`
	} `json:"data"`
}

func (s *Server) readServerList() *serverList {
	data, err := os.ReadFile(s.opt.Serverlist)
	if err != nil {
		return nil
	}
	var sl serverList
	if json.Unmarshal(data, &sl) != nil {
		return nil
	}
	return &sl
}

// freeNodes returns free endpoints only; refresh fetches a fresh serverlist.
func (s *Server) freeNodes(refresh bool) []Node {
	if refresh || !fileExists(s.opt.Serverlist) {
		s.refreshServerList()
	}
	sl := s.readServerList()
	if sl == nil {
		return nil
	}
	var out []Node
	for _, region := range sl.Data {
		for _, n := range region.Nodes {
			if n.ProOnly || n.IP == "" {
				continue
			}
			out = append(out, Node{Country: region.ShortName, Hostname: n.Hostname, IP: n.IP})
		}
	}
	return out
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (s *Server) refreshServerList() {
	req, err := http.NewRequest(http.MethodGet,
		"https://assets.windscribe.com/serverlist/openvpn/0/0", nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "curl/8")
	client := &http.Client{Timeout: 40 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	buf, err := io.ReadAll(resp.Body)
	if err != nil {
		return
	}
	tmp := s.opt.Serverlist + ".tmp"
	if os.WriteFile(tmp, buf, 0o644) != nil {
		return
	}
	_ = os.Rename(tmp, s.opt.Serverlist)
}

func nodeCountry(n Node) string {
	cc, _, _ := strings.Cut(n.Country, "-")
	return strings.ToUpper(cc)
}

func (s *Server) pickNode(country string) *Node {
	pool := s.freeNodes(false)
	if country != "" {
		cc := strings.ToUpper(country)
		var hits []Node
		for _, n := range pool {
			if nodeCountry(n) == cc {
				hits = append(hits, n)
			}
		}
		pool = hits
	}
	if len(pool) == 0 {
		return nil
	}
	n := pool[randInt(len(pool))]
	return &n
}

// rotateNode walks a shuffled order for a key; only reshuffles when exhausted
// or the pool membership changed.
func (s *Server) rotateNode(country, key string) *Node {
	pool := s.freeNodes(false)
	if country != "" {
		cc := strings.ToUpper(country)
		var hits []Node
		for _, n := range pool {
			if nodeCountry(n) == cc {
				hits = append(hits, n)
			}
		}
		pool = hits
	}
	if len(pool) == 0 {
		return nil
	}
	ips := make([]string, len(pool))
	for i, n := range pool {
		ips[i] = n.IP
	}
	k := key
	if k == "" {
		if country != "" {
			k = strings.ToUpper(country)
		} else {
			k = "ALL"
		}
	}
	s.mu.Lock()
	st := s.st.Rotate[k]
	if st == nil || !sameSet(st.Order, ips) || st.Pos >= len(st.Order) {
		order := append([]string(nil), ips...)
		randShuffle(order)
		st = &RotateState{Order: order, Size: len(order)}
		s.st.Rotate[k] = st
	}
	ip := st.Order[st.Pos]
	st.Pos++
	st.UpdatedAt = float64(time.Now().Unix())
	s.saveLocked()
	s.mu.Unlock()
	for i := range pool {
		if pool[i].IP == ip {
			return &pool[i]
		}
	}
	return nil
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x := map[string]int{}
	for _, v := range a {
		x[v]++
	}
	for _, v := range b {
		if x[v] == 0 {
			return false
		}
		x[v]--
	}
	return true
}

// countryNames maps a country code to a display name; multi-region countries
// collapse to their common prefix.
func (s *Server) countryNames() map[string]string {
	sl := s.readServerList()
	names := map[string]map[string]bool{}
	if sl != nil {
		for _, region := range sl.Data {
			hasFree := false
			for _, n := range region.Nodes {
				if !n.ProOnly && n.IP != "" {
					hasFree = true
					break
				}
			}
			if !hasFree {
				continue
			}
			cc, _, _ := strings.Cut(region.ShortName, "-")
			cc = strings.ToUpper(cc)
			if names[cc] == nil {
				names[cc] = map[string]bool{}
			}
			name := region.Name
			if name == "" {
				name = cc
			}
			names[cc][name] = true
		}
	}
	out := map[string]string{}
	for cc, group := range names {
		lists := make([][]string, 0, len(group))
		for name := range group {
			lists = append(lists, strings.Fields(name))
		}
		var common []string
		for i := 0; ; i++ {
			var word string
			for j, parts := range lists {
				if i >= len(parts) {
					word = ""
					break
				}
				if j == 0 {
					word = parts[i]
				} else if parts[i] != word {
					word = ""
					break
				}
			}
			if word == "" {
				break
			}
			common = append(common, word)
		}
		if len(common) > 0 {
			out[cc] = strings.Join(common, " ")
		} else {
			out[cc] = cc
		}
	}
	return out
}

func sortedCountries(names map[string]string) []string {
	out := make([]string, 0, len(names))
	for cc := range names {
		out = append(out, cc)
	}
	sort.Slice(out, func(i, j int) bool { return names[out[i]] < names[out[j]] })
	return out
}
