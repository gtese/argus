//go:build linux

package behavior

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestSFTPOpenHelper(t *testing.T) {
	path := os.Getenv("ARGUS_SFTP_HELPER_FILE")
	if path == "" {
		return
	}
	write, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := write.Truncate(7873); err != nil {
		t.Fatal(err)
	}
	_ = write.Close()
	read, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	time.Sleep(150 * time.Millisecond)
}

func TestEBPFOpenatCapturesSFTPMetadata(t *testing.T) {
	if os.Getenv("ARGUS_SFTP_METADATA_INTEGRATION") != "1" {
		t.Skip("requires Linux root/eBPF integration environment")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan ebpfObservation, 256)
	runtime, err := startEBPF(ctx, events)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	if !runtime.openat {
		t.Fatal("SFTP openat metadata probe did not attach")
	}
	root := t.TempDir()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "sftp-server")
	if err := os.Symlink(executable, link); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "report.txt")
	command := exec.Command(link, "-test.run=^TestSFTPOpenHelper$")
	command.Env = append(os.Environ(), "ARGUS_SFTP_HELPER_FILE="+target)
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = command.Process.Kill()
		_, _ = command.Process.Wait()
	}()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case observation := <-events:
			if observation.Kind == ebpfEventOpen && observation.FilePath == target {
				if observation.TGID != uint32(command.Process.Pid) {
					t.Fatalf("openat tgid = %d, want %d", observation.TGID, command.Process.Pid)
				}
				size, ok := resolveOpenRegularFileSize("/proc", int(observation.TGID), "report.txt")
				if !ok || size != 7873 {
					t.Fatalf("open file size = %d, %v, want 7873, true", size, ok)
				}
				return
			}
		case <-deadline:
			t.Fatal("sftp-server openat metadata event was not observed")
		}
	}
}
