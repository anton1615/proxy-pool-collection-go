package foxyclient

import (
	"fmt"
	"os"
	"sync"
	"time"
)

// statusPayload is the exact controller.py status-file shape.
type statusPayload struct {
	UpdatedAt          string   `json:"updated_at"`
	PID                int      `json:"pid"`
	ProxyPassExpiresAt *string  `json:"proxy_pass_expires_at"`
	SecondsUntilExpiry *float64 `json:"seconds_until_expiry"`
	Accepting          bool     `json:"accepting"`
	Reason             string   `json:"reason"`
}

type statusWriter struct {
	path string
	mu   sync.Mutex
}

func newStatusWriter(path string) *statusWriter { return &statusWriter{path: path} }

func (w *statusWriter) write(pass *proxyPass, accepting bool, reason string) error {
	if w == nil || w.path == "" {
		return nil
	}
	now := time.Now().UTC()
	payload := statusPayload{
		UpdatedAt: pythonISO(now),
		PID:       os.Getpid(),
		Accepting: accepting,
		Reason:    reason,
	}
	if pass != nil {
		expires := pass.expiresAt()
		exp := pythonISO(expires)
		seconds := expires.Sub(now).Seconds()
		payload.ProxyPassExpiresAt = &exp
		payload.SecondsUntilExpiry = &seconds
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return writeJSONAtomic(w.path, payload, true)
}

// pythonISO renders a UTC timestamp like datetime.isoformat(): microseconds
// only when non-zero, then the +00:00 offset.
func pythonISO(t time.Time) string {
	t = t.UTC()
	base := t.Format("2006-01-02T15:04:05")
	if micro := t.Nanosecond() / 1000; micro != 0 {
		base = fmt.Sprintf("%s.%06d", base, micro)
	}
	return base + "+00:00"
}
