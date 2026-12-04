//go:build !linux

package adguard

// parker is nil where there is no epoll: relays then keep their accept loop.
type parker struct{}

func newParker() *parker          { return nil }
func (p *parker) add(r *Relay)    { go r.start() }
func (p *parker) forget(r *Relay) {}
