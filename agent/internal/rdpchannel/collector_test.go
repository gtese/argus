package rdpchannel

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gtese/argus/agent/internal/identity"
	v1 "github.com/gtese/argus/contracts/v1"
)

type fakeAccountLookup struct{}

func (fakeAccountLookup) ResolveUID(uid uint32) identity.Account {
	if uid == 1423602104 {
		return identity.Account{UID: uid, Username: "linyiyao", Source: identity.SourceAD, Known: true}
	}
	return identity.Account{UID: uid, Username: "uid:" + itoa(uid), Source: identity.SourceUnknown}
}

func (a fakeAccountLookup) ResolveUsername(username string) identity.Account {
	if username == "linyiyao" {
		return identity.Account{UID: 1423602104, Username: username, Source: identity.SourceAD, Known: true}
	}
	return identity.Account{Username: username, Source: identity.SourceUnknown}
}

func itoa(value uint32) string {
	if value == 0 {
		return "0"
	}
	var out [20]byte
	index := len(out)
	for value > 0 {
		index--
		out[index] = byte('0' + value%10)
		value /= 10
	}
	return string(out[index:])
}

func installFakeChansrv(t *testing.T, procRoot string, pid int, uid uint32, executable, logPath string) {
	t.Helper()
	base := filepath.Join(procRoot, itoa(uint32(pid)))
	if err := os.MkdirAll(filepath.Join(base, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(executable, filepath.Join(base, "exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "status"), []byte("Name:\txrdp-chansrv\nUid:\t"+itoa(uid)+"\t"+itoa(uid)+"\t"+itoa(uid)+"\t"+itoa(uid)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "cgroup"), []byte("0::/user.slice/user-1423602104.slice/session-10.scope\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(logPath, filepath.Join(base, "fd", "3")); err != nil {
		t.Fatal(err)
	}
}

func xrdpContextFixture() string {
	return "[2026-12-17T17:42:42.105+0800] [INFO ] Socket 14: connection accepted from [::ffff:172.16.10.253]:62534\n" +
		"[2026-12-17T17:42:43.669+0800] [INFO ] Connected client computer name: tri-mac-006\n" +
		"[2026-12-17T17:42:43.933+0800] [INFO ] xrdp_wm_log_msg: Performing login request for linyiyao\n" +
		"[2026-12-17T17:42:44.118+0800] [INFO ] xrdp_wm_log_msg: login was successful - creating session\n" +
		"[2026-12-17T17:42:44.123+0800] [INFO ] xrdp_wm_log_msg: session is available on display 10 for user linyiyao\n" +
		"[2026-12-17T17:42:44.129+0800] [INFO ] lib_mod_log_peer: xrdp_pid=332618 connected to Xorg_pid=128035 Xorg_uid=1423602104 Xorg_gid=1423600513 client=[::ffff:172.16.10.253]:62534\n"
}

func TestPollCollectsOnlyVerifiedS2CFileTransfers(t *testing.T) {
	root := t.TempDir()
	procRoot := filepath.Join(root, "proc")
	logPath := filepath.Join(root, "xrdp-chansrv.10.log")
	contextPath := filepath.Join(root, "xrdp.log")
	statePath := filepath.Join(root, "state", "rdp.json")
	initial := "[2026-12-17T17:42:44.211+0800] [INFO ] nChannels 2\n" +
		"[2026-12-17T17:44:07.000+0800] [INFO ] C2S: Transferred a file: filename=/home/linyiyao/桌面/incoming.txt, uid=1423602104\n" +
		"[2026-12-17T17:44:08.751+0800] [INFO ] S2C: Transferred a file: filename=/home/linyiyao/桌面/123.txt, uid=1423602104\n" +
		"[2026-12-17T17:44:09.000+0800] [INFO ] S2C: Transferred a file: filename=/home/linyiyao/桌面/spoof.txt, uid=999\n" +
		"[2026-12-17T17:45:06.724+0800] [INFO ] S2C: Transferred a file: filename=/home/linyiyao/桌面/123(复件).txt, uid=1423602104\n"
	if err := os.WriteFile(logPath, []byte(initial), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(contextPath, []byte(xrdpContextFixture()), 0o600); err != nil {
		t.Fatal(err)
	}
	installFakeChansrv(t, procRoot, 128042, 1423602104, "/usr/sbin/xrdp-chansrv", logPath)
	now := time.Date(2026, 12, 17, 9, 46, 0, 0, time.UTC)
	collector := New(Options{
		ProcRoot: procRoot, XRDPLogPath: contextPath, StatePath: statePath,
		StartAtEnd: false, Accounts: fakeAccountLookup{}, Now: func() time.Time { return now },
	})
	records, coverage, err := collector.PollOnce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if coverage.Mode != "rdp_chansrv_file" || len(records) != 2 {
		t.Fatalf("records/coverage = %#v / %#v", records, coverage)
	}
	first := records[0]
	if first.Kind != v1.EventKindRemoteEgress || first.Actor == nil ||
		first.Actor.Username != "linyiyao" || first.Actor.UID != 1423602104 ||
		first.Actor.AccountSource != identity.SourceAD || first.Process == nil ||
		first.Process.PID != 128042 || first.Process.Executable != "/usr/sbin/xrdp-chansrv" {
		t.Fatalf("first identity/process = %#v", first)
	}
	if first.Flow == nil || first.Flow.DestinationIP != "172.16.10.253" || first.Flow.DestinationPort != 62534 {
		t.Fatalf("first flow = %#v", first.Flow)
	}
	if first.Attributes["file_transfer_confirmed"] != "true" ||
		first.Attributes["transfer_process"] != "xrdp-chansrv" ||
		first.Attributes["protocol"] != "rdp" ||
		first.Attributes["transfer_direction"] != "server_to_client" ||
		first.Attributes["file_name"] != "123.txt" ||
		first.Attributes["source_path"] != "/home/linyiyao/桌面/123.txt" ||
		first.Attributes["remote_computer"] != "tri-mac-006" ||
		first.Attributes["rdp_display"] != "10" ||
		first.Attributes["content_visibility"] != "unsupported" {
		t.Fatalf("first attributes = %#v", first.Attributes)
	}
	if records[1].Attributes["file_name"] != "123(复件).txt" ||
		!records[1].ObservedAt.Equal(time.Date(2026, 12, 17, 9, 45, 6, 724_000_000, time.UTC)) {
		t.Fatalf("second record = %#v", records[1])
	}
	info, err := os.Stat(statePath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state permissions = %v, err=%v", info.Mode().Perm(), err)
	}
	// Repeating the poll must not duplicate already committed lines.
	repeated, _, err := collector.PollOnce(t.Context())
	if err != nil || len(repeated) != 0 {
		t.Fatalf("repeated poll = %#v, %v", repeated, err)
	}
}

func TestPartialTailWaitsForNewlineAndPersistsCursor(t *testing.T) {
	root := t.TempDir()
	procRoot := filepath.Join(root, "proc")
	logPath := filepath.Join(root, "xrdp-chansrv.10.log")
	contextPath := filepath.Join(root, "xrdp.log")
	statePath := filepath.Join(root, "state.json")
	line := "[2026-12-17T17:45:06.724+0800] [INFO ] S2C: Transferred a file: filename=/home/linyiyao/桌面/123.txt, uid=1423602104"
	if err := os.WriteFile(logPath, []byte(line), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(contextPath, []byte(xrdpContextFixture()), 0o600); err != nil {
		t.Fatal(err)
	}
	installFakeChansrv(t, procRoot, 128042, 1423602104, "/usr/sbin/xrdp-chansrv", logPath)
	collector := New(Options{
		ProcRoot: procRoot, XRDPLogPath: contextPath, StatePath: statePath,
		StartAtEnd: false, Accounts: fakeAccountLookup{},
	})
	records, _, err := collector.PollOnce(t.Context())
	if err != nil || len(records) != 0 {
		t.Fatalf("partial line records = %#v, %v", records, err)
	}
	file, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("\n"); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	records, _, err = collector.PollOnce(t.Context())
	if err != nil || len(records) != 1 {
		t.Fatalf("completed line records = %#v, %v", records, err)
	}
	// A new collector process resumes after the persisted cursor.
	restarted := New(Options{
		ProcRoot: procRoot, XRDPLogPath: contextPath, StatePath: statePath,
		StartAtEnd: true, Accounts: fakeAccountLookup{},
	})
	records, _, err = restarted.PollOnce(t.Context())
	if err != nil || len(records) != 0 {
		t.Fatalf("restart replayed committed line = %#v, %v", records, err)
	}
}

func TestSpoofedExecutableIsIgnored(t *testing.T) {
	root := t.TempDir()
	procRoot := filepath.Join(root, "proc")
	logPath := filepath.Join(root, "xrdp-chansrv.10.log")
	contextPath := filepath.Join(root, "xrdp.log")
	if err := os.WriteFile(logPath, []byte("[2026-12-17T17:45:06.724+0800] [INFO ] S2C: Transferred a file: filename=/tmp/secret.txt, uid=1423602104\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(contextPath, []byte(xrdpContextFixture()), 0o600); err != nil {
		t.Fatal(err)
	}
	installFakeChansrv(t, procRoot, 128042, 1423602104, "/tmp/xrdp-chansrv", logPath)
	collector := New(Options{
		ProcRoot: procRoot, XRDPLogPath: contextPath, StatePath: filepath.Join(root, "state.json"),
		StartAtEnd: false, Accounts: fakeAccountLookup{},
	})
	records, _, err := collector.PollOnce(t.Context())
	if err != nil || len(records) != 0 {
		t.Fatalf("spoofed process produced records = %#v, %v", records, err)
	}
}

func TestParseXRDPContexts(t *testing.T) {
	contexts := ParseXRDPContexts([]byte(xrdpContextFixture()))
	context := contexts[10]
	if context.Username != "linyiyao" || context.RemoteIP != "172.16.10.253" ||
		context.RemotePort != 62534 || context.ComputerName != "tri-mac-006" {
		t.Fatalf("context = %#v", context)
	}
}
