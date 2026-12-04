// Package portalloc hands out ports from a persisted counter, skipping the ones
// that are not free right now.
package portalloc

import (
	"fmt"
	"net"

	sqlstore "github.com/anton1615/proxy-pool-collection-go/internal/store"
)

// Counter is the persisted band-wrapped counter (sqlite meta row).
type Counter interface {
	NextPort(key string, base int) (int, error)
}

// Allocator skips busy ports after taking a number from the counter. A band can
// open with a run of long-lived listeners, so the default walks a whole band.
type Allocator struct {
	Counter  Counter
	MaxSkips int
	Free     func(port int) bool
}

// Allocate returns the next free port for key.
func (a *Allocator) Allocate(key string, base int) (int, error) {
	if a.Counter == nil {
		return 0, fmt.Errorf("portalloc: nil counter")
	}
	max := a.MaxSkips
	if max <= 0 {
		max = sqlstore.PortBand
	}
	free := a.Free
	if free == nil {
		free = Free
	}
	for i := 0; i < max; i++ {
		port, err := a.Counter.NextPort(key, base)
		if err != nil {
			return 0, err
		}
		if free(port) {
			return port, nil
		}
	}
	return 0, fmt.Errorf("portalloc: no free port after %d skips from base %d", max, base)
}

// Free reports whether 127.0.0.1:port can be bound right now.
func Free(port int) bool {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	ln.Close()
	return true
}
