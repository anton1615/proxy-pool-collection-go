package ws

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/anton1615/proxy-pool-collection-go/internal/supervise"
)

// Tunnel is one OpenVPN process plus the inner SOCKS listener bound to its
// tun device. A slot maps 1:1 to an account.
type Tunnel struct {
	Slot      int
	NodeIP    string
	Acct      Account
	Label     string
	Dev       string
	InnerPort int
	LogPath   string

	proc    *supervise.Proc
	socks   *innerSocks
	stop    chan struct{}
	up      atomic.Bool
	lastErr string
}

// Up reports an established tunnel with a live process.
func (t *Tunnel) Up() bool { return t != nil && t.up.Load() }

// Err is the last start failure.
func (t *Tunnel) Err() string { return t.lastErr }

func (s *Server) startTunnel(slot int, nodeIP string, acct Account) *Tunnel {
	t := &Tunnel{Slot: slot, NodeIP: nodeIP, Acct: acct, Label: labelOf(acct),
		Dev: tunName(s.opt.TunBase, slot), InnerPort: s.opt.InnerBase + slot,
		LogPath: filepath.Join(s.opt.LogDir, fmt.Sprintf("slot%d.log", slot)),
		stop:    make(chan struct{})}
	start := s.opt.StartTunnel
	if start == nil {
		start = s.realStartTunnel
	}
	start(t)
	return t
}

func (s *Server) realStartTunnel(t *Tunnel) bool {
	_ = os.MkdirAll(s.opt.LogDir, 0o755)
	conf, err := s.writeOvpn(t.Slot, t.NodeIP)
	if err != nil {
		t.lastErr = "openvpn config: " + err.Error()
		return false
	}
	auth := filepath.Join(s.opt.ConfDir, fmt.Sprintf("slot%d.auth", t.Slot))
	if err := os.WriteFile(auth, []byte(t.Acct.OvpnUser+"\n"+t.Acct.OvpnPass+"\n"), 0o600); err != nil {
		t.lastErr = "auth file: " + err.Error()
		return false
	}
	// Truncated here: OpenVPN clears its own log seconds after spawn on a
	// loaded host, and the wait below must not read the previous run.
	logFile, err := os.OpenFile(t.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND|os.O_TRUNC, 0o644)
	if err != nil {
		t.lastErr = "log: " + err.Error()
		return false
	}
	args := []string{s.opt.OpenVPN, "--config", conf, "--dev", t.Dev, "--dev-type", "tun",
		"--auth-user-pass", auth, "--route-nopull",
		"--pull-filter", "ignore", "route",
		"--pull-filter", "ignore", "route-ipv6",
		"--pull-filter", "ignore", "dhcp-option",
		"--pull-filter", "ignore", "redirect-gateway",
		"--script-security", "0", "--nobind", "--verb", "3",
		"--log", t.LogPath, "--connect-timeout", "15", "--connect-retry-max", "2"}
	proc, err := supervise.Start(supervise.Spec{Name: "openvpn", Args: args, Log: logFile})
	_ = logFile.Close()
	if err != nil {
		t.lastErr = "openvpn spawn failed: " + err.Error()
		return false
	}
	t.proc = proc
	go func() { _ = proc.Wait() }()

	deadline := time.Now().Add(50 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(time.Second)
		txt := readFileString(t.LogPath)
		if strings.Contains(txt, "Initialization Sequence Completed") {
			t.up.Store(true)
			break
		}
		if strings.Contains(txt, "AUTH_FAILED") {
			t.lastErr = "AUTH_FAILED"
			break
		}
		select {
		case <-proc.Done():
			time.Sleep(500 * time.Millisecond)
			txt = readFileString(t.LogPath)
			if strings.Contains(txt, "AUTH_FAILED") {
				t.lastErr = "AUTH_FAILED"
			} else if strings.Contains(txt, "Initialization Sequence Completed") {
				t.up.Store(true)
			} else {
				t.lastErr = "tunnel failed"
			}
		default:
		}
		if !t.up.Load() && t.lastErr != "" {
			break
		}
	}
	if !t.up.Load() {
		t.stopNow()
		return false
	}
	socks, err := startSocks(t.InnerPort, t.Dev, t.stop)
	if err != nil {
		t.lastErr = "inner socks: " + err.Error()
		t.stopNow()
		return false
	}
	t.socks = socks
	return true
}

func readFileString(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(data)
}

// writeOvpn builds the serve config: server-supplied base plus free node IP.
func (s *Server) writeOvpn(slot int, nodeIP string) (string, error) {
	_ = os.MkdirAll(s.opt.ConfDir, 0o755)
	base, err := os.ReadFile(s.opt.Template)
	if err != nil {
		return "", err
	}
	path := filepath.Join(s.opt.ConfDir, fmt.Sprintf("slot%d.ovpn", slot))
	body := trimRightNewline(string(base))
	body += fmt.Sprintf("\nremote %s\nport %d\nproto %s\ntun-mtu 1400\nmssfix 1300\nresolv-retry infinite\n",
		nodeIP, s.opt.WSPort, s.opt.WSProto)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func trimRightNewline(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}

// Stop retires the tunnel and its inner SOCKS listener.
func (t *Tunnel) Stop() {
	if t == nil {
		return
	}
	select {
	case <-t.stop:
	default:
		close(t.stop)
	}
	t.stopNow()
}

func (t *Tunnel) stopNow() {
	t.up.Store(false)
	if t.socks != nil {
		t.socks.Close()
	}
	if t.proc != nil {
		_ = t.proc.Stop(8 * time.Second)
	}
}

// ---- inner SOCKS5 server bound to the tun device ----

type innerSocks struct {
	ln   net.Listener
	done chan struct{}
}

func (l *innerSocks) Close() {
	select {
	case <-l.done:
	default:
		close(l.done)
	}
	_ = l.ln.Close()
}

func startSocks(port int, dev string, stop <-chan struct{}) (*innerSocks, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return nil, err
	}
	s := &innerSocks{ln: ln, done: make(chan struct{})}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveInnerSocks(c, dev, stop)
		}
	}()
	return s, nil
}

func serveInnerSocks(c net.Conn, dev string, stop <-chan struct{}) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(25 * time.Second))
	head := make([]byte, 2)
	if !readFull(c, head) || head[0] != 5 {
		return
	}
	if _, err := io.CopyN(io.Discard, c, int64(head[1])); err != nil {
		return
	}
	if !writeAll(c, []byte{5, 0}) {
		return
	}
	req := make([]byte, 4)
	if !readFull(c, req) || req[1] != 1 {
		writeAll(c, []byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	host, port, ok := readSocksAddr(c, req[3])
	if !ok {
		return
	}
	up, err := dialDev(dev, host, port)
	if err != nil {
		return
	}
	defer up.Close()
	_ = up.SetDeadline(time.Time{})
	if !writeAll(c, []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}) {
		return
	}
	_ = c.SetDeadline(time.Time{})
	pipeBoth(c, up)
}

// dialDev connects through the tun device (root/NET_ADMIN required).
func dialDev(dev, host string, port int) (net.Conn, error) {
	d := net.Dialer{Timeout: 25 * time.Second,
		Control: func(_, _ string, c syscall.RawConn) error {
			var innerErr error
			if err := c.Control(func(fd uintptr) {
				innerErr = syscall.BindToDevice(int(fd), dev)
			}); err != nil {
				return err
			}
			return innerErr
		}}
	return d.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
}

func pipeBoth(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		buf := make([]byte, 64*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		_ = dst.(interface{ CloseWrite() error }).CloseWrite()
		done <- struct{}{}
	}
	go cp(b, a)
	go cp(a, b)
	<-done
	_ = a.Close()
	_ = b.Close()
}
