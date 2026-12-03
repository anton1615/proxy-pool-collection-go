package supervise

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExitCodeAndRanSeconds(t *testing.T) {
	log, err := os.Create(filepath.Join(t.TempDir(), "child.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	p, err := Start(Spec{Name: "fail", Args: []string{"sh", "-c", "echo hi; exit 3"}, Log: log})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	p.Wait()
	if p.ExitCode() != 3 {
		t.Fatalf("exit=%d want 3", p.ExitCode())
	}
	if p.RanSeconds() <= 0 {
		t.Fatalf("ran=%v", p.RanSeconds())
	}
}

func TestStopKillsProcessGroup(t *testing.T) {
	p, err := Start(Spec{Name: "sleep", Args: []string{"sh", "-c", "sleep 30"}})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	start := time.Now()
	if err := p.Stop(100 * time.Millisecond); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("stop did not return promptly")
	}
	if p.ExitCode() == 0 {
		t.Fatalf("exit=%d want a signal death code", p.ExitCode())
	}
}

func TestDoneClosesWhenWaitRuns(t *testing.T) {
	p, err := Start(Spec{Name: "exit3", Args: []string{"/bin/sh", "-c", "exit 3"}})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.Wait() }()
	select {
	case <-p.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Done did not close")
	}
	if p.ExitCode() != 3 {
		t.Fatalf("exit=%d", p.ExitCode())
	}
}
