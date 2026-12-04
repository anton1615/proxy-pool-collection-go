package ws

import (
	"fmt"
	"strconv"
	"time"
)

func (s *Server) accountsByLabel() map[string]Account {
	out := map[string]Account{}
	for _, a := range loadAccounts(s.opt.AccDir) {
		out[labelOf(a)] = a
	}
	return out
}

// provision warms a new tunnel in slot and flips the relay to it, then retires
// the previous tunnel after its connections drain.
func (s *Server) provision(uid string, meta *NodeMeta, node Node, batch []string, slot int) (*NodeMeta, string) {
	s.mu.Lock()
	used := s.inUseLabelsLocked()
	s.mu.Unlock()
	accounts := s.accountsByLabel()
	keep := make([]string, 0, len(batch))
	for _, label := range batch {
		if _, ok := accounts[label]; ok {
			keep = append(keep, label)
		}
	}
	for _, label := range keep {
		acct := accounts[label]
		if used[label] > 0 {
			continue
		}
		tun := s.startTunnel(slot, node.IP, acct)
		if tun.Up() {
			s.mu.Lock()
			m := s.st.Nodes[uid]
			if m == nil {
				s.mu.Unlock()
				tun.Stop()
				return nil, "no such node"
			}
			n := s.nodes[uid]
			if n == nil {
				relay, err := startRelay(s.opt.BindHost, m.PublicPort)
				if err != nil {
					s.mu.Unlock()
					tun.Stop()
					return nil, "front bind: " + err.Error()
				}
				n = &runtimeNode{relay: relay}
				relay.wake = func() int { return s.wake(uid) }
				s.nodes[uid] = n
			}
			relay := n.relay
			relay.SetTarget(tun.InnerPort)
			old := n.cur
			wasParked := n.parked
			n.cur = tun
			n.parked = false
			m.Slots[strconv.Itoa(slot)] = SlotMeta{Slot: slot, Cred: tun.Label,
				Dev: tun.Dev, InnerPort: tun.InnerPort, NodeIP: node.IP}
			m.Cred, m.NodeIP = tun.Label, node.IP
			m.Node, m.Country = node.Hostname, node.Country
			m.Batch = keep
			s.saveLocked()
			if old == nil && wasParked && n.slot != slot {
				// A parked tunnel leaves nothing to retire; its usage was
				// folded at park time, so only the slot record goes.
				s.settleSlotLocked(m, strconv.Itoa(n.slot))
			}
			if old != nil && old != tun && old.Slot != slot {
				n.draining = append(n.draining, old)
				go s.retireTunnel(uid, old, old.Slot)
			}
			s.mu.Unlock()
			return m, ""
		}
		errText := tun.Err()
		if errText == "" {
			errText = "tunnel failed"
		}
		if errText == "AUTH_FAILED" {
			s.mu.Lock()
			bad := true
			s.markLocked(tun.Label, &bad, nil, "AUTH_FAILED")
			s.mu.Unlock()
			continue
		}
		return nil, errText
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.st.Nodes[uid]
	if m != nil {
		m.Cred = ""
		m.Slots = map[string]SlotMeta{}
		s.saveLocked()
	}
	return m, "no usable account in batch"
}

// retireTunnel waits for its own connections to drain, killing idle
// keep-alives so the next request leaves through the new IP.
func (s *Server) retireTunnel(uid string, tun *Tunnel, slot int) {
	s.mu.Lock()
	n := s.nodes[uid]
	s.mu.Unlock()
	deadline := time.Now().Add(300 * time.Second)
	hard := deadline.Add(300 * time.Second)
	lastKill := time.Time{}
	for n != nil && n.relay != nil {
		if n.relay.ActiveFor(tun.InnerPort) == 0 {
			break
		}
		now := time.Now()
		if now.Sub(lastKill) >= time.Second {
			n.relay.KillIdle(tun.InnerPort, s.opt.KillReq, s.opt.KillResp)
			lastKill = now
		}
		if now.After(hard) {
			break
		}
		if now.After(deadline) {
			deadline = now.Add(300 * time.Second)
		}
		time.Sleep(500 * time.Millisecond)
	}
	tun.Stop()
	s.mu.Lock()
	if m := s.st.Nodes[uid]; m != nil {
		s.settleSlotLocked(m, strconv.Itoa(slot))
	}
	if n != nil {
		for i, old := range n.draining {
			if old == tun {
				n.draining = append(n.draining[:i], n.draining[i+1:]...)
				break
			}
		}
	}
	s.mu.Unlock()
}

// rotateAccount swaps to another account in the same batch on the same node.
func (s *Server) rotateAccount(uid, reason string) (*NodeMeta, string) {
	s.mu.Lock()
	meta := s.st.Nodes[uid]
	if meta == nil {
		s.mu.Unlock()
		return nil, "no such node"
	}
	bad := meta.Cred
	used := s.inUseLabelsLocked()
	var batch []string
	for _, l := range meta.Batch {
		if l != bad && s.acctAvailableLocked(l) && used[l] == 0 {
			batch = append(batch, l)
		}
	}
	if len(batch) == 0 {
		s.refillBatchLocked(meta, maxInt(s.opt.APIPerNode, len(meta.Batch)+1))
		for _, l := range meta.Batch {
			if l != bad && s.acctAvailableLocked(l) && used[l] == 0 {
				batch = append(batch, l)
			}
		}
		if len(batch) == 0 {
			exclude := map[string]bool{bad: true}
			if a := s.pickAccountLocked(exclude); a != nil {
				batch = []string{labelOf(*a)}
				meta.Batch = append(meta.Batch, labelOf(*a))
			}
		}
		if len(batch) == 0 {
			meta.Cred = ""
			s.saveLocked()
			s.mu.Unlock()
			return meta, "account pool exhausted"
		}
	}
	node := Node{IP: meta.NodeIP, Hostname: meta.Node, Country: meta.Country}
	slot := s.allocSlotLocked()
	s.mu.Unlock()
	return s.provision(uid, meta, node, batch, slot)
}

// switchNode warms a new slot then flips the relay, keeping the public port.
func (s *Server) switchNode(uid string, node Node) (*NodeMeta, string) {
	s.mu.Lock()
	meta := s.st.Nodes[uid]
	if meta == nil {
		s.mu.Unlock()
		return nil, "no such node"
	}
	if meta.Cred == "" || !s.acctAvailableLocked(meta.Cred) {
		s.mu.Unlock()
		if meta.Cred == "" {
			return s.rotateAccount(uid, "no cred")
		}
		return s.rotateAccount(uid, "cred unavailable")
	}
	batch := []string{meta.Cred}
	seen := map[string]bool{meta.Cred: true}
	for _, l := range meta.Batch {
		if l != "" && !seen[l] {
			seen[l] = true
			batch = append(batch, l)
		}
	}
	slot := s.allocSlotLocked()
	s.mu.Unlock()
	return s.provision(uid, meta, node, batch, slot)
}

// ensureNode registers a public uid or restores it after a restart.
func (s *Server) ensureNode(uid string, node *Node) (*NodeMeta, string) {
	s.mu.Lock()
	meta := s.st.Nodes[uid]
	if meta != nil && !meta.Restore {
		if s.nodes[uid] != nil {
			s.mu.Unlock()
			return meta, ""
		}
	}
	if meta != nil && meta.Restore {
		meta.Restore = false
		if node == nil {
			node = &Node{IP: meta.NodeIP, Hostname: meta.Node, Country: meta.Country}
		}
	}
	if node == nil {
		s.mu.Unlock()
		return nil, "no free node available"
	}
	if meta == nil {
		slot := s.allocSlotLocked()
		meta = &NodeMeta{UID: uid, PrimarySlot: slot,
			PublicPort: s.opt.FrontBase + slot, Slots: map[string]SlotMeta{},
			CreatedAt: float64(time.Now().Unix())}
		s.st.Nodes[uid] = meta
		s.saveLocked()
	}
	slot := meta.PrimarySlot
	s.refillBatchLocked(meta, s.opt.APIPerNode)
	var batch []string
	for _, l := range meta.Batch {
		if s.acctAvailableLocked(l) {
			batch = append(batch, l)
		}
	}
	s.saveLocked()
	if len(batch) == 0 {
		// Python keeps the reserved uid/port and only fails the request; the
		// next poll retries once accounts land.
		s.saveLocked()
		s.mu.Unlock()
		return nil, "account pool empty (wait for register to push accounts)"
	}
	s.mu.Unlock()
	m, err := s.provision(uid, meta, *node, batch, slot)
	if err != "" {
		// Keep the reservation: the uid and its public port survive a server
		// that will not connect, so a retry lands on the same port. Only the
		// slot records go, because no device was created.
		s.mu.Lock()
		if m := s.st.Nodes[uid]; m != nil {
			m.Slots = map[string]SlotMeta{}
			s.saveLocked()
		}
		s.mu.Unlock()
		return nil, err
	}
	return m, ""
}

// reprovision brings a down node back without losing its public port. With no
// tunnel left the recorded server has just failed, so another free one goes
// first; a dead tunnel retries its own server before moving.
func (s *Server) reprovision(uid string) (*NodeMeta, string) {
	s.mu.Lock()
	meta := s.st.Nodes[uid]
	if meta == nil {
		s.mu.Unlock()
		return nil, "no such node"
	}
	// A dead tunnel may still hold its device, so a live node needs a new slot.
	// Without one nothing holds the reserved slot: the first attempt reuses it,
	// so a restore that lands on another server burns no slot number.
	live := s.nodes[uid] != nil
	slot := meta.PrimarySlot
	if live {
		slot = s.allocSlotLocked()
	}
	batch := append([]string{meta.Cred}, meta.Batch...)
	stored := Node{IP: meta.NodeIP, Hostname: meta.Node, Country: meta.Country}
	s.mu.Unlock()
	seen := map[string]bool{}
	acc := make([]string, 0, len(batch))
	for _, l := range batch {
		if l != "" && !seen[l] {
			seen[l] = true
			acc = append(acc, l)
		}
	}
	if len(acc) == 0 {
		return nil, "account pool empty (wait for register to push accounts)"
	}
	try := func(n Node) (*NodeMeta, string) { return s.provision(uid, meta, n, acc, slot) }
	next := func() {
		s.mu.Lock()
		slot = s.allocSlotLocked()
		s.mu.Unlock()
	}
	if !live {
		if fresh := s.pickNode(stored.Country); fresh != nil && *fresh != stored {
			if m, err := try(*fresh); err == "" {
				return m, ""
			}
			next()
		}
	}
	m, err := try(stored)
	if err == "" {
		return m, ""
	}
	fresh := s.pickNode(stored.Country)
	if fresh == nil || *fresh == stored {
		return nil, err
	}
	next()
	logf("%s: %s on %s, moved to %s", uid, err, stored.Hostname, fresh.Hostname)
	return try(*fresh)
}

func (s *Server) deleteNode(uid string) bool {
	s.mu.Lock()
	meta := s.st.Nodes[uid]
	n := s.nodes[uid]
	delete(s.st.Nodes, uid)
	delete(s.nodes, uid)
	s.saveLocked()
	s.mu.Unlock()
	var draining []*Tunnel
	if n != nil {
		draining = append(draining, n.draining...)
	}
	if n != nil {
		if n.relay != nil {
			n.relay.Close()
		}
		if n.cur != nil {
			n.cur.Stop()
		}
		for _, old := range draining {
			old.Stop()
		}
	}
	if meta != nil {
		s.mu.Lock()
		for key := range meta.Slots {
			s.settleSlotLocked(meta, key)
		}
		s.saveLocked()
		s.mu.Unlock()
	}
	return n != nil || meta != nil
}

func (s *Server) rotateNodeFor(uid, country, key string) (*Node, *NodeMeta, string) {
	node := s.rotateNode(country, key)
	if node == nil {
		return nil, nil, "no free node for that country"
	}
	meta, err := s.switchNode(uid, *node)
	return node, meta, err
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// superviseLoop reconciles ingress, month rollover, dead tunnels and quotas.
func (s *Server) superviseLoop() {
	tick := time.NewTicker(s.opt.Poll)
	defer tick.Stop()
	for range tick.C {
		s.superviseOnce()
	}
}

// parkLoop parks every tunnel whose port saw no client for IdleTTL.
func (s *Server) parkLoop() {
	if s.opt.IdleTTL <= 0 {
		return
	}
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for range tick.C {
		s.parkIdle()
	}
}

func (s *Server) superviseOnce() {
	s.mu.Lock()
	s.rollMonthLocked()
	ingested := s.ingestInbox()
	type snap struct {
		uid  string
		meta NodeMeta
		up   bool
	}
	var snaps []snap
	for uid, meta := range s.st.Nodes {
		up := false
		if n := s.nodes[uid]; n != nil {
			// A parked node has no tunnel on purpose; a connection wakes it.
			if n.parked {
				continue
			}
			up = n.cur != nil && n.cur.Up()
		}
		snaps = append(snaps, snap{uid: uid, meta: *meta, up: up})
	}
	s.mu.Unlock()
	if ingested > 0 {
		logf("inbox ingested: %d", ingested)
	}
	for _, sn := range snaps {
		meta := sn.meta
		if !sn.up {
			if _, err := s.reprovision(sn.uid); err != "" {
				logf("%s: reprovision failed (%s)", sn.uid, err)
			} else {
				logf("%s: tunnel re-provisioned", sn.uid)
			}
			continue
		}
		label := meta.Cred
		accounts := s.accountsByLabel()
		acct, ok := accounts[label]
		if !ok {
			continue
		}
		s.mu.Lock()
		used, limit := s.acctUsedLocked(label), s.acctLimitLocked(acct)
		s.mu.Unlock()
		if limit > 0 && float64(used) >= float64(limit)*s.opt.QuotaProbe {
			rep := s.probeQuota(acct)
			if rep != nil && rep.Max > 0 && float64(rep.Used) >= float64(rep.Max)*s.opt.QuotaSoft {
				if _, err := s.rotateAccount(sn.uid, fmt.Sprintf("api quota %d/%d", rep.Used, rep.Max)); err != "" {
					logf("%s: rotate failed (%s)", sn.uid, err)
				}
				continue
			}
			if rep != nil && rep.Max > 0 {
				s.mu.Lock()
				used, limit = s.acctUsedLocked(label), s.acctLimitLocked(acct)
				s.mu.Unlock()
			}
		}
		if limit > 0 && float64(used) >= float64(limit)*s.opt.QuotaSoft {
			if _, err := s.rotateAccount(sn.uid, fmt.Sprintf("quota %d/%d", used, limit)); err != "" {
				logf("%s: rotate failed (%s)", sn.uid, err)
			}
		}
	}
}

// parkIdle stops the tunnel of every node whose port saw no client for
// IdleTTL. The public port stays bound, so the next connection wakes it.
func (s *Server) parkIdle() {
	s.mu.Lock()
	uids := make([]string, 0, len(s.nodes))
	for uid, n := range s.nodes {
		if !n.parked && n.cur != nil && n.relay != nil && n.relay.IdleFor() >= s.opt.IdleTTL {
			uids = append(uids, uid)
		}
	}
	s.mu.Unlock()
	for _, uid := range uids {
		s.parkNode(uid)
	}
}

// parkNode stops a node's idle tunnel, keeping its slot, account and port.
// Usage is folded before the device goes away: the tunnel comes back with
// zeroed counters.
func (s *Server) parkNode(uid string) {
	s.mu.Lock()
	n := s.nodes[uid]
	s.mu.Unlock()
	if n == nil {
		return
	}
	n.wake.Lock()
	defer n.wake.Unlock()
	s.mu.Lock()
	ttl := s.opt.IdleTTL
	tun := n.cur
	if n.parked || tun == nil || n.relay == nil || n.relay.IdleFor() < ttl {
		s.mu.Unlock()
		return
	}
	n.relay.KillIdle(tun.InnerPort, ttl, ttl)
	if n.relay.ActiveFor(tun.InnerPort) != 0 {
		s.mu.Unlock()
		return
	}
	rx, tx := s.devBytes(tun.Dev)
	n.parked, n.cur, n.slot = true, nil, tun.Slot
	s.mu.Unlock()
	n.relay.SetTarget(0)
	tun.Stop()
	s.mu.Lock()
	s.acctStateLocked(tun.Label).UsedBytes += rx + tx
	s.saveLocked()
	s.mu.Unlock()
	logf("%s: idle %s, tunnel parked in slot %d (port kept)", uid, ttl, tun.Slot)
}

// wake restarts a parked node's tunnel for an arriving connection and returns
// its inner port; 0 while it is down. The node's wake lock lets one caller
// provision while the others wait for the result.
func (s *Server) wake(uid string) int {
	s.mu.Lock()
	n := s.nodes[uid]
	s.mu.Unlock()
	if n == nil {
		return 0
	}
	n.wake.Lock()
	defer n.wake.Unlock()
	s.mu.Lock()
	m := s.st.Nodes[uid]
	if m == nil {
		s.mu.Unlock()
		return 0
	}
	target, slot := 0, n.slot
	if n.cur != nil {
		target = n.cur.InnerPort
	}
	parked := n.parked
	node := Node{IP: m.NodeIP, Hostname: m.Node, Country: m.Country}
	batch := append([]string{m.Cred}, m.Batch...)
	s.mu.Unlock()
	if target != 0 || !parked {
		return target
	}
	_, err := s.provision(uid, m, node, batch, slot)
	s.mu.Lock()
	woke := n.cur != nil
	if woke {
		target = n.cur.InnerPort
	} else {
		// A tunnel that will not come back is a dead one: the supervisor's
		// reprovision path owns it now, not every retrying client.
		n.parked = false
	}
	s.mu.Unlock()
	if woke {
		logf("%s: woke parked tunnel in slot %d", uid, slot)
	} else {
		logf("%s: wake failed (%s)", uid, err)
	}
	return target
}

func logf(format string, args ...any) {
	fmt.Printf("[pool] "+format+"\n", args...)
}
