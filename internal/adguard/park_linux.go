//go:build linux

package adguard

import (
	"sync"
	"syscall"
)

// parker watches parked listeners with one epoll set: a parked relay owns no
// goroutine, and the first connection brings its accept loop back.
type parker struct {
	epfd int
	mu   sync.Mutex
	rels map[int32]*Relay // listener fd -> relay
}

func newParker() *parker {
	fd, err := syscall.EpollCreate1(0)
	if err != nil {
		return nil
	}
	p := &parker{epfd: fd, rels: map[int32]*Relay{}}
	go p.loop()
	return p
}

// add hands a parked relay's listener to the epoll set. A connection already
// waiting in the backlog fires at once: the set is level-triggered.
func (p *parker) add(r *Relay) {
	if p == nil {
		go r.start()
		return
	}
	rc, err := r.ln.SyscallConn()
	if err != nil {
		go r.start()
		return
	}
	ctl := 0
	rc.Control(func(fd uintptr) {
		p.mu.Lock()
		p.rels[int32(fd)] = r
		p.mu.Unlock()
		r.mu.Lock()
		r.parkFd = int32(fd)
		r.mu.Unlock()
		ev := syscall.EpollEvent{Events: syscall.EPOLLIN, Fd: int32(fd)}
		if err := syscall.EpollCtl(p.epfd, syscall.EPOLL_CTL_ADD, int(fd), &ev); err != nil {
			ctl = 1
		}
	})
	if ctl != 0 {
		// Unwatched: keep the loop rather than a relay nobody wakes.
		p.forget(r)
		go r.start()
	}
}

// forget stops watching a relay's listener; -1 means it is not watched.
func (p *parker) forget(r *Relay) {
	if p == nil {
		return
	}
	r.mu.Lock()
	fd := r.parkFd
	r.parkFd = -1
	r.mu.Unlock()
	p.mu.Lock()
	delete(p.rels, fd)
	p.mu.Unlock()
	if fd >= 0 {
		_ = syscall.EpollCtl(p.epfd, syscall.EPOLL_CTL_DEL, int(fd), nil)
	}
}

func (p *parker) loop() {
	events := make([]syscall.EpollEvent, 64)
	for {
		n, err := syscall.EpollWait(p.epfd, events, -1)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return
		}
		for _, ev := range events[:n] {
			p.mu.Lock()
			r := p.rels[ev.Fd]
			delete(p.rels, ev.Fd)
			p.mu.Unlock()
			if r == nil {
				continue
			}
			r.mu.Lock()
			r.parkFd = -1
			r.mu.Unlock()
			_ = syscall.EpollCtl(p.epfd, syscall.EPOLL_CTL_DEL, int(ev.Fd), nil)
			go r.start()
		}
	}
}
