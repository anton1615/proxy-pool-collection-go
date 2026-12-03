package vgspeed

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Proc is a running mihomo child.
type Proc interface {
	Alive() bool
	ExitCode() int
	Tail(lines int) string
	Stop(grace time.Duration)
}

// Runner abstracts the two child-process shapes. Tests use a fake.
type Runner interface {
	// Run executes a one-shot command (curl) and returns stdout even when the
	// deadline killed it; timedOut reports a deadline kill.
	Run(ctx context.Context, bin string, args []string, timeout time.Duration) (stdout []byte, timedOut bool, err error)
	// Start launches mihomo with stdout+stderr appended to logPath.
	Start(ctx context.Context, bin string, args []string, logPath, dir string) (Proc, error)
}

// Runtime holds the injectable clock, logger, HTTP client, child runner, load
// reader and startup delay.
type Runtime struct {
	Now           func() time.Time
	Sleep         func(time.Duration) bool
	Logf          func(string)
	HTTP          *http.Client
	Runner        Runner
	LoadAvg       func() float64
	MihomoStartup time.Duration
}

// NewRuntime returns the production dependencies.
func NewRuntime() *Runtime {
	return &Runtime{
		Now:           time.Now,
		Sleep:         func(d time.Duration) bool { time.Sleep(d); return true },
		Logf:          func(msg string) { fmt.Fprintln(os.Stderr, msg) },
		HTTP:          &http.Client{Timeout: 90 * time.Second},
		Runner:        OS{},
		LoadAvg:       ReadLoadAvg1,
		MihomoStartup: 7 * time.Second,
	}
}

func (r *Runtime) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runtime) logf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if r == nil || r.Logf == nil {
		fmt.Fprintln(os.Stderr, msg)
		return
	}
	r.Logf(msg)
}

func (r *Runtime) httpClient() *http.Client {
	if r != nil && r.HTTP != nil {
		return r.HTTP
	}
	return &http.Client{Timeout: 90 * time.Second}
}

func (r *Runtime) runner() Runner {
	if r != nil && r.Runner != nil {
		return r.Runner
	}
	return OS{}
}

func (r *Runtime) sleep(d time.Duration) bool {
	if r != nil && r.Sleep != nil {
		return r.Sleep(d)
	}
	time.Sleep(d)
	return true
}

// ReadLoadAvg1 reads the 1-minute load average.
func ReadLoadAvg1() float64 {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	return v
}

// OS is the production Runner.
type OS struct{}

type osProc struct {
	cmd     *exec.Cmd
	logPath string
	logFile *os.File
	done    chan struct{}
	err     error
	closeMu sync.Once
}

// Start launches the child in its own process group, appends stdout+stderr to
// logPath, and reaps it in a goroutine so Alive/ExitCode never block.
func (OS) Start(ctx context.Context, bin string, args []string, logPath, dir string) (Proc, error) {
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(bin, args...)
	cmd.Stdout = log
	cmd.Stderr = log
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		log.Close()
		return nil, err
	}
	p := &osProc{cmd: cmd, logPath: logPath, logFile: log, done: make(chan struct{})}
	go func() {
		p.err = cmd.Wait()
		close(p.done)
	}()
	return p, nil
}

func (p *osProc) Alive() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

func (p *osProc) ExitCode() int {
	select {
	case <-p.done:
		if p.cmd.ProcessState != nil {
			return p.cmd.ProcessState.ExitCode()
		}
	default:
	}
	return -1
}

func (p *osProc) closeLog() {
	p.closeMu.Do(func() { _ = p.logFile.Close() })
}

func (p *osProc) Tail(lines int) string {
	data, err := os.ReadFile(p.logPath)
	if err != nil {
		return ""
	}
	text := strings.TrimSpace(string(data))
	if text == "" {
		return ""
	}
	parts := strings.Split(text, "\n")
	if len(parts) > lines {
		parts = parts[len(parts)-lines:]
	}
	out := strings.Join(parts, " || ")
	if len(out) > 400 {
		out = out[:400]
	}
	return out
}

func (p *osProc) Stop(grace time.Duration) {
	select {
	case <-p.done:
		p.closeLog()
		return
	default:
	}
	pid := p.cmd.Process.Pid
	_ = syscall.Kill(-pid, syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(grace):
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		<-p.done
	}
	p.closeLog()
}

// Run executes a one-shot child and keeps partial stdout on timeout.
func (OS) Run(ctx context.Context, bin string, args []string, timeout time.Duration) ([]byte, bool, error) {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, bin, args...)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &bytes.Buffer{}
	err := cmd.Run()
	timedOut := errors.Is(runCtx.Err(), context.DeadlineExceeded)
	return stdout.Bytes(), timedOut, err
}
