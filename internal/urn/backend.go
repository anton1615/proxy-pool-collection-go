package urn

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// backend is one urnproxy child process serving one client.
type backend struct {
	uid       string
	port      int
	tokens    []string
	startedAt float64

	cmd     *exec.Cmd
	logFile *os.File
	done    chan struct{}
	waitErr error
	once    sync.Once
}

func (b *backend) alive() bool {
	if b == nil {
		return false
	}
	select {
	case <-b.done:
		return false
	default:
		return true
	}
}

// stop sends SIGTERM to the adapter (the live wrapper signals the process,
// not the group), waits grace, then SIGKILLs.
func (b *backend) stop(grace time.Duration) {
	if b == nil || b.cmd == nil || b.cmd.Process == nil {
		return
	}
	select {
	case <-b.done:
		return
	default:
	}
	_ = b.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-b.done:
		return
	case <-time.After(grace):
	}
	_ = b.cmd.Process.Kill()
	select {
	case <-b.done:
	case <-time.After(5 * time.Second):
	}
}

func (m *manager) spawnBackend(inst *Instance, tokens []string, internalPort int) (*backend, error) {
	m.mu.Lock()
	proxy, country := inst.Proxy, inst.Country
	uid := inst.UID
	m.mu.Unlock()
	args := []string{"--addr", net.JoinHostPort("127.0.0.1", strconv.Itoa(internalPort))}
	if proxy != "" {
		args = append(args, "--provider-id", proxy)
	} else if country != "" {
		args = append(args, "--country", country)
	}
	m.logf("starting urnproxy for %s: %s", uid, strings.Join(args, " "))
	if err := os.MkdirAll(m.opts.LogDir, 0o755); err != nil {
		return nil, err
	}
	logPath := filepath.Join(m.opts.LogDir, safeName(uid)+".log")
	logFile, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	userAuth := ""
	if len(tokens) > 0 {
		userAuth = tokens[0]
	}
	env := withEnv(os.Environ(), "USER_AUTH", userAuth)
	if len(tokens) > 0 {
		if jwt := m.cachedJWT(tokens[0]); jwt != "" {
			env = withEnv(env, "BY_JWT", jwt)
		}
	}
	env = withEnv(env, "PASSWORD", "urn-pool")
	env = withEnv(env, "PPC_URN_OWNER", m.marker)
	for _, extra := range m.opts.ExtraEnv {
		key, value, ok := strings.Cut(extra, "=")
		if ok {
			env = withEnv(env, key, value)
		}
	}
	cmd := exec.Command(m.opts.UrnProxy, args...)
	cmd.Env = env
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		logFile.Close()
		return nil, err
	}
	b := &backend{
		uid:       uid,
		port:      internalPort,
		tokens:    append([]string(nil), tokens...),
		startedAt: m.nowFloat(),
		cmd:       cmd,
		logFile:   logFile,
		done:      make(chan struct{}),
	}
	go func() {
		b.waitErr = cmd.Wait()
		if b.logFile != nil {
			b.logFile.Close()
		}
		b.once.Do(func() { close(b.done) })
	}()
	return b, nil
}

// withEnv replaces key instead of appending a duplicate: glibc getenv returns
// the first match, so an inherited stale value must be removed.
func withEnv(env []string, key, value string) []string {
	prefix := key + "="
	out := env[:0]
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			continue
		}
		out = append(out, entry)
	}
	return append(out, prefix+value)
}

// waitReady polls the adapter's port until it accepts, or the child dies.
func (m *manager) waitReady(port int, timeout time.Duration, proc *backend) bool {
	deadline := time.Now().Add(timeout)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for time.Now().Before(deadline) {
		if proc != nil && !proc.alive() {
			return false
		}
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			conn.Close()
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

// sweepOrphans kills adapter children of this process whose port no live
// instance owns. Leftover adapters starve the URnetwork auth API.
func (m *manager) sweepOrphans() int {
	live := map[int]bool{}
	m.mu.Lock()
	for _, inst := range m.instances {
		live[inst.InternalPort] = true
	}
	m.mu.Unlock()
	me := os.Getpid()
	killed := 0
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		ppid, ok := procPPID(pid)
		if !ok || ppid != me {
			continue
		}
		argv, ok := procArgv(pid)
		if !ok || len(argv) == 0 || filepath.Base(argv[0]) != "urnproxy" {
			continue
		}
		port := portFromArgv(argv)
		if port <= 0 || live[port] {
			continue
		}
		if err := syscall.Kill(pid, syscall.SIGKILL); err == nil {
			killed++
		}
	}
	if killed > 0 {
		m.logf("  swept %d orphan urnproxy process(es)", killed)
	}
	return killed
}

// killOurBackends kills adapters left by an earlier owner. The live wrapper
// kills every urnproxy on the host; the Go role only kills children carrying
// this pool's marker, so sibling pools survive a restart.
func (m *manager) killOurBackends() int {
	markerEnv := "PPC_URN_OWNER=" + m.marker
	wantName := filepath.Base(m.opts.UrnProxy)
	killed := 0
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		argv, ok := procArgv(pid)
		if !ok || len(argv) == 0 || filepath.Base(argv[0]) != wantName {
			continue
		}
		environ, ok := procEnviron(pid)
		if !ok {
			continue
		}
		found := false
		for _, kv := range environ {
			if kv == markerEnv {
				found = true
				break
			}
		}
		if !found {
			continue
		}
		if err := syscall.Kill(pid, syscall.SIGKILL); err == nil {
			killed++
		}
	}
	if killed > 0 {
		m.logf("stopped %d leftover urnproxy process(es)", killed)
	}
	return killed
}

func procPPID(pid int) (int, bool) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, false
	}
	// The command name is parenthesized and may contain spaces; ppid is the
	// second field after the final ')'.
	idx := strings.LastIndexByte(string(raw), ')')
	if idx < 0 {
		return 0, false
	}
	fields := strings.Fields(string(raw[idx+1:]))
	if len(fields) < 2 {
		return 0, false
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, false
	}
	return ppid, true
}

func procArgv(pid int) ([]string, bool) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return nil, false
	}
	parts := strings.Split(string(raw), "\x00")
	if len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 {
		return nil, false
	}
	return parts, true
}

func procEnviron(pid int) ([]string, bool) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil {
		return nil, false
	}
	return strings.Split(string(raw), "\x00"), true
}

func portFromArgv(argv []string) int {
	for i, arg := range argv {
		if arg != "--addr" || i+1 >= len(argv) {
			continue
		}
		_, portStr, err := net.SplitHostPort(argv[i+1])
		if err != nil {
			idx := strings.LastIndexByte(argv[i+1], ':')
			if idx < 0 {
				return 0
			}
			portStr = argv[i+1][idx+1:]
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return 0
		}
		return port
	}
	return 0
}
