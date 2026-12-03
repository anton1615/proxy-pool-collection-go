// Package supervise starts engine children in their own process group and
// reaps them deterministically.
package supervise

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// Spec describes one child process.
type Spec struct {
	Name string
	Args []string
	Env  []string
	Log  *os.File
	Dir  string
}

// Proc is a started child.
type Proc struct {
	name     string
	cmd      *exec.Cmd
	log      *os.File
	started  time.Time
	waitOnce sync.Once
	err      error
	done     chan struct{}
}

// Start launches the child with Setpgid so Stop can signal the whole group.
func Start(spec Spec) (*Proc, error) {
	if len(spec.Args) == 0 {
		return nil, errors.New("supervise: empty args")
	}
	cmd := exec.Command(spec.Args[0], spec.Args[1:]...)
	cmd.Env = spec.Env
	cmd.Dir = spec.Dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if spec.Log != nil {
		// One shared append file for stdout and stderr: no copy goroutine and
		// no pipe-buffer deadlock, matching the Python spawn.
		cmd.Stdout = spec.Log
		cmd.Stderr = spec.Log
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &Proc{name: spec.Name, cmd: cmd, log: spec.Log, started: time.Now(), done: make(chan struct{})}, nil
}

// PID returns the child pid (0 before start).
func (p *Proc) PID() int {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

// Wait blocks until the child exits and records the exit status.
func (p *Proc) Wait() error {
	if p == nil || p.cmd == nil {
		return nil
	}
	p.waitOnce.Do(func() {
		p.err = p.cmd.Wait()
		close(p.done)
	})
	return p.err
}

// Done is closed once the child has been reaped.
func (p *Proc) Done() <-chan struct{} {
	if p == nil {
		return nil
	}
	return p.done
}

// ExitCode maps the wait result to a shell-like exit code.
func (p *Proc) ExitCode() int {
	if p == nil || p.cmd == nil || p.cmd.ProcessState == nil {
		return -1
	}
	return p.cmd.ProcessState.ExitCode()
}

// RanSeconds reports how long the child lived.
func (p *Proc) RanSeconds() float64 {
	if p == nil {
		return 0
	}
	return time.Since(p.started).Seconds()
}

func cleanStop(err error) error {
	var exit *exec.ExitError
	if err != nil && errors.As(err, &exit) && exit.ProcessState != nil {
		if ws, ok := exit.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return nil
		}
	}
	return err
}

// Stop signals the process group with SIGTERM, waits up to grace, then SIGKILLs.
func (p *Proc) Stop(grace time.Duration) error {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return nil
	}
	select {
	case <-p.done:
		return nil
	default:
	}
	pid := p.cmd.Process.Pid
	_ = syscall.Kill(-pid, syscall.SIGTERM)
	done := make(chan error, 1)
	go func() { done <- p.Wait() }()
	select {
	case err := <-done:
		return cleanStop(err)
	case <-time.After(grace):
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		select {
		case err := <-done:
			return cleanStop(err)
		case <-time.After(5 * time.Second):
			return fmt.Errorf("supervise: %s did not exit after SIGKILL", p.name)
		}
	}
}
