//go:build linux

package content

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type sshFixture struct {
	dir    string
	port   int
	key    string
	client string
	cmd    *exec.Cmd
	logs   bytes.Buffer
}

func startSSHFixture(t *testing.T) *sshFixture {
	t.Helper()
	if os.Getenv("ARGUS_CONTENT_INTEGRATION") != "1" {
		t.Skip("requires Linux root/eBPF integration environment")
	}
	if os.Geteuid() != 0 {
		t.Skip("SSH fixture requires root to start an isolated sshd")
	}
	sshdPath := ""
	for _, name := range []string{"sshd", "ssh-keygen", "scp", "sftp", "rsync", "git"} {
		if path, err := exec.LookPath(name); err != nil {
			t.Skipf("%s is unavailable: %v", name, err)
		} else if name == "sshd" {
			sshdPath = path
		}
	}
	dir, err := os.MkdirTemp("/run", "argus-ssh-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	fixture := &sshFixture{dir: dir}
	fixture.key = filepath.Join(dir, "client")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", fixture.key).CombinedOutput(); err != nil {
		t.Fatalf("generate client key: %v: %s", err, out)
	}
	hostKey := filepath.Join(dir, "host")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKey).CombinedOutput(); err != nil {
		t.Fatalf("generate host key: %v: %s", err, out)
	}
	clientPub, err := os.ReadFile(fixture.key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	authorized := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(authorized, clientPub, 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fixture.port = listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	config := fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
AddressFamily inet
HostKey %s
AuthorizedKeysFile %s
PermitRootLogin yes
PubkeyAuthentication yes
PasswordAuthentication no
ChallengeResponseAuthentication no
UsePAM yes
StrictModes no
UseDNS no
PidFile %s
Subsystem sftp internal-sftp
LogLevel ERROR
`, fixture.port, hostKey, authorized, filepath.Join(dir, "sshd.pid"))
	configPath := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	fixture.cmd = exec.Command(sshdPath, "-D", "-e", "-f", configPath)
	fixture.cmd.Stdout = &fixture.logs
	fixture.cmd.Stderr = &fixture.logs
	if err := fixture.cmd.Start(); err != nil {
		t.Fatalf("start sshd: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, dialErr := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(fixture.port), 100*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			t.Cleanup(func() {
				_ = fixture.cmd.Process.Kill()
				_, _ = fixture.cmd.Process.Wait()
			})
			return fixture
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("fixture sshd did not listen: %s", fixture.logs.String())
	return nil
}

func (f *sshFixture) options() []string {
	return []string{
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "LogLevel=ERROR",
		"-o", "IdentitiesOnly=yes",
		"-i", f.key,
	}
}

type observedCapture struct {
	fileChunks     atomic.Uint64
	passwordChunks atomic.Uint64
}

func newSSHFixtureCollector(t *testing.T) (*Collector, context.CancelFunc, *observedCapture) {
	t.Helper()
	scanner, err := NewScanner(ScannerOptions{HMACKey: bytes.Repeat([]byte{0x42}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	collector := NewCollector(scanner, CollectorOptions{
		Supported: map[string]struct{}{
			"ssh": {}, "scp": {}, "sftp": {}, "rsync": {}, "git": {},
		},
		CaptureAll: true,
	})
	observed := &observedCapture{}
	longA := bytes.Repeat([]byte("A"), 128)
	collector.observe = func(event captureEvent) {
		if bytes.Contains(event.Data, longA) {
			observed.fileChunks.Add(1)
		}
		if bytes.Contains(event.Data, []byte("password=")) {
			observed.passwordChunks.Add(1)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := collector.Start(ctx); err != nil {
		cancel()
		t.Fatalf("start EVP uprobe: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = collector.Close()
	})
	return collector, cancel, observed
}

func waitForSSHContent(t *testing.T, collector *Collector, observed *observedCapture, secret, expectedTool string) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		records, _, err := collector.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, record := range records {
			if record.Kind != "content.match" || record.Content == nil || len(record.Content.RuleIDs) == 0 {
				continue
			}
			encoded, _ := json.Marshal(record)
			if strings.Contains(string(encoded), secret) {
				t.Fatalf("plaintext leaked in content event: %s", encoded)
			}
			assertServerSafeContentEvent(t, record)
			if expectedTool != "" && filepath.Base(record.Process.Executable) != expectedTool {
				t.Fatalf("tool = %q, want %q", record.Process.Executable, expectedTool)
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	captured, snapshotDrops, unsupportedDrops, noMatchDrops, localDrops, noFlowDrops := collector.DebugCounts()
	t.Fatalf("no content.match for %s; captured=%d max_call_bytes=%d observed_file_chunks=%d observed_password_chunks=%d snapshotDrops=%d unsupported=%d noMatch=%d local=%d noFlow=%d",
		expectedTool, captured, collector.MaxCapturedLength(), observed.fileChunks.Load(), observed.passwordChunks.Load(),
		snapshotDrops, unsupportedDrops, noMatchDrops, localDrops, noFlowDrops)
}

func writeFixtureFile(t *testing.T, path, secret string) {
	t.Helper()
	// Put the synthetic marker in the second SSH data packet of a >64 KiB
	// transfer so the test proves later writes are covered, not only the
	// initial handshake or first 216-byte sample.
	payload := strings.Repeat("A", 60*1024) + "\npassword=" + secret + "\n" + strings.Repeat("B", 4096)
	if err := os.WriteFile(path, []byte(payload), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestSSHTransportContentCoverage(t *testing.T) {
	fixture := startSSHFixture(t)
	collector, _, observed := newSSHFixtureCollector(t)
	remote := fmt.Sprintf("root@127.0.0.1:%s", fixture.dir)

	t.Run("scp", func(t *testing.T) {
		source := filepath.Join(fixture.dir, "scp-source.txt")
		secret := "ScpTransportSecret123456"
		writeFixtureFile(t, source, secret)
		args := []string{"-q", "-P", strconv.Itoa(fixture.port)}
		args = append(args, fixture.options()...)
		args = append(args, source, remote+"/scp-destination.txt")
		if out, err := exec.Command("scp", args...).CombinedOutput(); err != nil {
			t.Fatalf("scp: %v: %s; sshd: %s", err, out, fixture.logs.String())
		}
		waitForSSHContent(t, collector, observed, secret, "scp")
	})

	t.Run("sftp", func(t *testing.T) {
		source := filepath.Join(fixture.dir, "sftp-source.txt")
		secret := "SftpTransportSecret123456"
		writeFixtureFile(t, source, secret)
		batch := filepath.Join(fixture.dir, "sftp.batch")
		if err := os.WriteFile(batch, []byte("put "+source+" "+fixture.dir+"/sftp-destination.txt\n"), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"-q", "-b", batch, "-P", strconv.Itoa(fixture.port)}
		args = append(args, fixture.options()...)
		args = append(args, "root@127.0.0.1")
		if out, err := exec.Command("sftp", args...).CombinedOutput(); err != nil {
			t.Fatalf("sftp: %v: %s; sshd: %s", err, out, fixture.logs.String())
		}
		waitForSSHContent(t, collector, observed, secret, "sftp")
	})

	t.Run("rsync", func(t *testing.T) {
		source := filepath.Join(fixture.dir, "rsync-source.txt")
		secret := "RsyncTransportSecret123456"
		writeFixtureFile(t, source, secret)
		sshCommand := "/usr/bin/ssh -p " + strconv.Itoa(fixture.port) + " -i " + fixture.key +
			" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
		args := []string{"-q", "-a", "-e", sshCommand, source, remote + "/rsync-destination.txt"}
		if out, err := exec.Command("rsync", args...).CombinedOutput(); err != nil {
			t.Fatalf("rsync: %v: %s; sshd: %s", err, out, fixture.logs.String())
		}
		waitForSSHContent(t, collector, observed, secret, "rsync")
	})

	t.Run("git-ssh", func(t *testing.T) {
		bare := filepath.Join(fixture.dir, "remote.git")
		work := filepath.Join(fixture.dir, "work")
		runGit(t, fixture.dir, "init", "--bare", bare)
		runGit(t, fixture.dir, "init", work)
		runGit(t, work, "config", "user.email", "argus@example.invalid")
		runGit(t, work, "config", "user.name", "Argus Test")
		secret := "GitSshTransportSecret123456"
		writeFixtureFile(t, filepath.Join(work, "fixture.txt"), secret)
		runGit(t, work, "add", "fixture.txt")
		runGit(t, work, "commit", "-m", "synthetic fixture")
		runGit(t, work, "remote", "add", "origin", "root@127.0.0.1:"+bare)
		command := exec.Command("git", "-C", work, "push", "origin", "HEAD:refs/heads/main")
		command.Env = append(os.Environ(), "GIT_SSH_COMMAND=/usr/bin/ssh -p "+strconv.Itoa(fixture.port)+
			" -i "+fixture.key+" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR")
		if out, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git push over ssh: %v: %s; sshd: %s", err, out, fixture.logs.String())
		}
		// Git compresses pack data before handing it to ssh. The EVP stream
		// is captured, but default zlib compression prevents a reliable
		// plaintext content assertion. Verify that we do not claim content
		// coverage for Git-over-SSH in the product compatibility matrix.
		time.Sleep(500 * time.Millisecond)
		for {
			records, _, err := collector.Collect(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(records) == 0 {
				break
			}
			for _, record := range records {
				if strings.Contains(recordKeyMaterial(record), secret) {
					t.Fatal("Git secret unexpectedly present in captured evidence")
				}
			}
		}
		if got := collector.VisibilityFor("/usr/bin/git"); got != "unknown" {
			t.Fatalf("git-over-ssh content visibility = %q, want unknown", got)
		}
		if collector.CaptureCount() == 0 {
			t.Fatal("Git-over-SSH transport was not observed by the EVP adapter")
		}
	})
}

func recordKeyMaterial(record any) string {
	encoded, _ := json.Marshal(record)
	return string(encoded)
}

func runGit(t *testing.T, directory string, args ...string) {
	t.Helper()
	full := append([]string{"-C", directory}, args...)
	if out, err := exec.Command("git", full...).CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
}
