package foxyclient

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// sessionTokenPool is the rotating set of FxA session tokens read from a
// file: one token per line, blanks and '#' comments skipped, duplicates
// dropped. The active index persists to <file>.state keyed by the whole
// file's SHA-256 so editing the file invalidates stale activation state.
type sessionTokenPool struct {
	tokens      []string
	checksum    string
	statePath   string
	activeIndex int
}

type tokenState struct {
	Checksum    string `json:"checksum"`
	ActiveIndex int    `json:"active_index"`
}

func loadSessionTokenPool(path string) (*sessionTokenPool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var tokens []string
	for _, line := range strings.Split(string(raw), "\n") {
		token := strings.TrimSpace(line)
		if token == "" || strings.HasPrefix(token, "#") {
			continue
		}
		if seen[token] {
			continue
		}
		seen[token] = true
		tokens = append(tokens, token)
	}
	if len(tokens) == 0 {
		return nil, fmt.Errorf("no session tokens found in %s", path)
	}
	sum := sha256.Sum256(raw)
	pool := &sessionTokenPool{
		tokens:    tokens,
		checksum:  hex.EncodeToString(sum[:]),
		statePath: path + ".state",
	}
	pool.activeIndex = pool.loadActiveIndex()
	return pool, nil
}

func (p *sessionTokenPool) loadActiveIndex() int {
	data, err := os.ReadFile(p.statePath)
	if err != nil {
		return 0
	}
	var st tokenState
	if err := json.Unmarshal(data, &st); err != nil {
		return 0
	}
	if st.Checksum != p.checksum {
		return 0
	}
	if st.ActiveIndex >= 0 && st.ActiveIndex < len(p.tokens) {
		return st.ActiveIndex
	}
	return 0
}

func (p *sessionTokenPool) persistActiveIndex() {
	payload, err := json.Marshal(tokenState{Checksum: p.checksum, ActiveIndex: p.activeIndex})
	if err != nil {
		return
	}
	dir := filepath.Dir(p.statePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(p.statePath)+".tmp-")
	if err != nil {
		return
	}
	name := tmp.Name()
	if _, err := tmp.Write(payload); err != nil {
		tmp.Close()
		os.Remove(name)
		return
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return
	}
	if err := os.Rename(name, p.statePath); err != nil {
		os.Remove(name)
	}
}

func (p *sessionTokenPool) current() string {
	return p.tokens[p.activeIndex]
}

// rotate advances to the next token, returning "" once every token has been
// tried (no wrap-around), matching the Python pool.
func (p *sessionTokenPool) rotate() string {
	next := p.activeIndex + 1
	if next >= len(p.tokens) {
		return ""
	}
	p.activeIndex = next
	p.persistActiveIndex()
	return p.current()
}
