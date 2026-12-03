package foxyclient

import (
	"hash/fnv"
	"sync"
)

// sessionPool is a small pool of upstream sessions. With more than one
// session, SOCKS clients are assigned by a stable hash of the affinity key
// (the client's source IP), so repeated connections from one client keep
// egressing through the same upstream session.
type sessionPool struct {
	factory  func() (upstreamSession, error)
	mu       sync.Mutex
	sessions []upstreamSession
	rr       uint64
}

func newSessionPool(size int, factory func() (upstreamSession, error)) *sessionPool {
	if size < 1 {
		size = 1
	}
	return &sessionPool{factory: factory, sessions: make([]upstreamSession, size)}
}

// start eagerly connects every session before the listener accepts traffic.
func (p *sessionPool) start() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.sessions {
		s, err := p.factory()
		if err != nil {
			p.closeLocked()
			return err
		}
		p.sessions[i] = s
	}
	return nil
}

func (p *sessionPool) UpdateToken(token string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.sessions {
		if s != nil {
			s.UpdateToken(token)
		}
	}
}

func (p *sessionPool) OpenStream(host string, port int, affinityKey string) (tunnelStream, error) {
	p.mu.Lock()
	var index int
	if affinityKey != "" {
		h := fnv.New32a()
		_, _ = h.Write([]byte(affinityKey))
		index = int(h.Sum32() % uint32(len(p.sessions)))
	} else {
		index = int(p.rr % uint64(len(p.sessions)))
		p.rr++
	}
	session := p.sessions[index]
	if session != nil && session.IsClosed() {
		session = nil
	}
	p.mu.Unlock()

	if session == nil {
		s, err := p.factory()
		if err != nil {
			return nil, err
		}
		p.mu.Lock()
		// Another goroutine may have reconnected this slot first; prefer it
		// so one dead session does not leak duplicate upstream connections.
		if current := p.sessions[index]; current != nil && !current.IsClosed() {
			p.mu.Unlock()
			_ = s.Close()
			session = current
		} else {
			p.sessions[index] = s
			p.mu.Unlock()
			session = s
		}
	}
	return session.OpenStream(host, port)
}

func (p *sessionPool) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closeLocked()
	return nil
}

func (p *sessionPool) closeLocked() {
	for i, s := range p.sessions {
		if s != nil {
			_ = s.Close()
			p.sessions[i] = nil
		}
	}
}
