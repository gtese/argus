//go:build linux

package updater

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestSystemdTransientWatchdog is intentionally opt-in because it creates a
// transient unit on the host. It is run on the Rocky 8 lab host during release
// acceptance to prove the same systemd-run path used by the updater.
func TestSystemdTransientWatchdog(t *testing.T) {
	if os.Getenv("ARGUS_UPDATER_SYSTEMD_INTEGRATION") != "1" {
		t.Skip("requires a Linux host with a running systemd manager")
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	if _, err := exec.LookPath("/bin/systemd-run"); err != nil {
		t.Skipf("systemd-run unavailable: %v", err)
	}
	root := t.TempDir()
	marker := filepath.Join(root, "started")
	script := filepath.Join(root, "probe.sh")
	body := "#!/bin/sh\nprintf started > " + shellQuote(marker) + "\nsleep 1\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := spawnWatchdogWithSystemd(ctx, script, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(marker); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("transient watchdog did not start")
}
