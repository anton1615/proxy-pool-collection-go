package ws

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// OpenVPN clears its own --log only once it is under way, seconds after spawn
// on a loaded host. The ready wait must not take the previous run's ready
// line for the new one, or a wake reports a tunnel that is not up yet.
func TestRealStartTunnelIgnoresStaleReadyLine(t *testing.T) {
	srv, dir := testServer(t)
	if err := os.WriteFile(srv.opt.Template, []byte("client\ndev tun\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Sleeps before it clears the log and reports ready, like a slow OpenVPN.
	script := "#!/bin/sh\nlog=\nprev=\nfor a in \"$@\"; do\n  [ \"$prev\" = --log ] && log=$a\n  prev=$a\ndone\nsleep 2\n: > \"$log\"\necho 'Initialization Sequence Completed' >> \"$log\"\nsleep 60\n"
	fake := filepath.Join(dir, "fake-openvpn")
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	srv.opt.OpenVPN = fake
	if err := os.MkdirAll(srv.opt.LogDir, 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(srv.opt.LogDir, "slot7.log")
	if err := os.WriteFile(logPath, []byte("Initialization Sequence Completed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tun := &Tunnel{Slot: 7, NodeIP: "198.51.100.1", Acct: Account{OvpnUser: "u", OvpnPass: "p"},
		Dev: tunName(srv.opt.TunBase, 7), InnerPort: freeBlock(t, 1), LogPath: logPath,
		stop: make(chan struct{})}
	start := time.Now()
	if !srv.realStartTunnel(tun) {
		t.Fatalf("tunnel not up: %s", tun.Err())
	}
	defer tun.Stop()
	if elapsed := time.Since(start); elapsed < 1500*time.Millisecond {
		t.Fatalf("ready after %v, before OpenVPN reported ready", elapsed)
	}
}
