package behavior

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gtese/argus/agent/internal/identity"
	v1 "github.com/gtese/argus/contracts/v1"
)

type fixtureDirectoryRunner struct {
	outputs map[string]string
}

func (r fixtureDirectoryRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := name
	for _, arg := range args {
		key += " " + arg
	}
	if output, ok := r.outputs[key]; ok {
		return []byte(output), nil
	}
	return nil, errors.New("account not found")
}

func TestLinuxCollectorEmitsBoundedProcessAndProxyNetworkEvents(t *testing.T) {
	root := t.TempDir()
	procRoot := filepath.Join(root, "proc")
	netRoot := filepath.Join(procRoot, "net")
	if err := os.MkdirAll(netRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	passwd := filepath.Join(root, "passwd")
	if err := os.WriteFile(passwd, []byte("alice:x:1000:1000::/home/alice:/bin/bash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	authPath := filepath.Join(root, "secure")
	if err := os.WriteFile(authPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	createProc(t, procRoot, 123, 1000, 42, []string{"sshd", "-D"}, "", "4444")
	if err := os.WriteFile(filepath.Join(netRoot, "tcp"), []byte("  sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode\n"+
		"   0: 6E3210AC:C350 FD0A10AC:0C38 01 00000000:00000000 00:00000000 00000000 1000 0 4444\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	collector := NewLinuxCollector(LinuxOptions{
		ProcRoot:         procRoot,
		AuthLogPath:      authPath,
		PasswdPath:       passwd,
		PollInterval:     time.Second,
		ProxyIP:          "172.16.10.253",
		ReadExistingAuth: true,
		MaxRecordsPerRun: 10,
		Now:              func() time.Time { return now },
	})
	first, coverage, err := collector.PollOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 0 {
		t.Fatalf("baseline emitted %d records, want 0", len(first))
	}
	if !coverage.Degraded || coverage.Mode != "proc_authlog_fallback" {
		t.Fatalf("coverage = %+v, want explicit degraded fallback", coverage)
	}

	createProc(t, procRoot, 124, 1000, 42, []string{
		"/usr/bin/curl", "--token=supersecret", "https://gpt.example.com/v1/upload", "--proxy", "http://172.16.10.253:3128",
	}, "/home/alice", "5555")
	if err := os.WriteFile(filepath.Join(procRoot, "124", "cgroup"),
		[]byte("0::/user.slice/user-1000.slice/session-42.scope\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(netRoot, "tcp"), []byte("  sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode\n"+
		"   0: 6E3210AC:C350 FD0A10AC:0C38 01 00000000:00000000 00:00000000 00000000 1000 0 4444\n"+
		"   1: 6E3210AC:C351 FD0A10AC:0C38 01 00000000:00000000 00:00000000 00000000 1000 0 5555\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	records, _, err := collector.PollOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var execRecord, flowRecord *Record
	for i := range records {
		switch records[i].Kind {
		case v1.EventKindProcessExec:
			execRecord = &records[i]
		case v1.EventKindNetworkConnect:
			flowRecord = &records[i]
		}
	}
	if execRecord == nil || execRecord.Process == nil || execRecord.Process.PID != 124 {
		t.Fatalf("missing process.exec record: %+v", records)
	}
	if execRecord.Process.Cgroup != "/user.slice/user-1000.slice/session-42.scope" {
		t.Fatalf("process cgroup = %q", execRecord.Process.Cgroup)
	}
	for _, arg := range execRecord.Process.Args {
		if strings.Contains(arg, "supersecret") {
			t.Fatalf("secret leaked in captured argv: %#v", execRecord.Process.Args)
		}
	}
	if flowRecord == nil || flowRecord.Flow == nil {
		t.Fatalf("missing network.connect record: %+v", records)
	}
	if flowRecord.Flow.DestinationIP != "172.16.10.253" || flowRecord.Flow.DestinationPort != 3128 {
		t.Fatalf("destination = %s:%d", flowRecord.Flow.DestinationIP, flowRecord.Flow.DestinationPort)
	}
	if flowRecord.Flow.Domain != "gpt.example.com" || flowRecord.Flow.DomainSource != "argv_url" || !flowRecord.Flow.ViaProxy {
		t.Fatalf("domain evidence = %+v", flowRecord.Flow)
	}

	if err := os.RemoveAll(filepath.Join(procRoot, "124")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(netRoot, "tcp"), []byte("  sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode\n"+
		"   0: 6E3210AC:C350 FD0A10AC:0C38 01 00000000:00000000 00:00000000 00000000 1000 0 4444\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	records, _, err = collector.PollOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	foundExit := false
	for _, record := range records {
		if record.Kind == v1.EventKindProcessExit && record.Process != nil && record.Process.PID == 124 {
			foundExit = true
		}
	}
	if !foundExit {
		t.Fatalf("missing process.exit for pid 124: %+v", records)
	}
}

func TestParseHexEndpointIPv6(t *testing.T) {
	addr, port, ok := parseHexEndpoint("00000000000000000000000001000000:01BB", true)
	if !ok || addr.String() != "::1" || port != 443 {
		t.Fatalf("parseHexEndpoint = %v %d %v", addr, port, ok)
	}
}

func TestReadProcessPreservesRealAndEffectiveUID(t *testing.T) {
	procRoot := filepath.Join(t.TempDir(), "proc")
	createProc(t, procRoot, 200, 1000, 1, []string{"sudo", "id"}, "/tmp", "")
	statusPath := filepath.Join(procRoot, "200", "status")
	if err := os.WriteFile(statusPath, []byte("Name:\tsudo\nUid:\t1000\t0\t1000\t1000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := readProcess(procRoot, 200, map[uint32]string{1000: "alice"}, 32, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if info.actor.UID != 1000 || info.actor.EUID != 0 {
		t.Fatalf("uid/euid = %d/%d, want 1000/0", info.actor.UID, info.actor.EUID)
	}
}

func TestLinuxCollectorReportsFDAndSocketTruncation(t *testing.T) {
	root := t.TempDir()
	procRoot := filepath.Join(root, "proc")
	netRoot := filepath.Join(procRoot, "net")
	if err := os.MkdirAll(netRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	passwd := filepath.Join(root, "passwd")
	if err := os.WriteFile(passwd, []byte("alice:x:1000:1000::/home/alice:/bin/bash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	authPath := filepath.Join(root, "secure")
	if err := os.WriteFile(authPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	createProc(t, procRoot, 301, 1000, 1, []string{"curl"}, "/tmp", "7001")
	if err := os.Symlink("socket:[7002]", filepath.Join(procRoot, "301", "fd", "4")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(netRoot, "tcp"), []byte("  sl local_address rem_address st\n"+
		"   0: 6E3210AC:C350 FD0A10AC:0C38 01 00000000:00000000 00:00000000 00000000 1000 0 7001\n"+
		"   1: 6E3210AC:C351 FD0A10AC:0C38 01 00000000:00000000 00:00000000 00000000 1000 0 7002\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	collector := NewLinuxCollector(LinuxOptions{
		ProcRoot: procRoot, AuthLogPath: authPath, PasswdPath: passwd,
		MaxFDScans: 10, MaxSockets: 1,
	})
	collector.ebpfOn.Store(true)
	_, coverage, err := collector.PollOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !coverage.Degraded {
		t.Fatalf("truncated socket inventory was not marked degraded: %+v", coverage)
	}
	foundSocketTruncated := false
	for _, reason := range coverage.Reasons {
		if reason == "socket_table_truncated" {
			foundSocketTruncated = true
		}
	}
	if !foundSocketTruncated {
		t.Fatalf("coverage reasons = %#v", coverage.Reasons)
	}
	_, fdTruncated := readSocketOwners(procRoot, collector.processes, 1)
	if !fdTruncated {
		t.Fatal("readSocketOwners did not report truncation")
	}
}

func TestReadSocketOwnersFindsSocketsBeyondLegacyPerProcessLimit(t *testing.T) {
	procRoot := filepath.Join(t.TempDir(), "proc")
	createProc(t, procRoot, 777, 1000, 1, []string{"curl"}, "/tmp", "")
	fdRoot := filepath.Join(procRoot, "777", "fd")
	for i := 1; i <= 300; i++ {
		if err := os.Symlink("pipe:[123]", filepath.Join(fdRoot, "x"+strconv.Itoa(i))); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("socket:[909090]", filepath.Join(fdRoot, "zz-socket")); err != nil {
		t.Fatal(err)
	}
	collector := NewLinuxCollector(LinuxOptions{
		ProcRoot: procRoot, AuthLogPath: filepath.Join(t.TempDir(), "missing"),
		PasswdPath: filepath.Join(t.TempDir(), "missing"),
	})
	collector.processes = map[procKey]procInfo{
		{pid: 777, start: 1}: {key: procKey{pid: 777, start: 1}},
	}
	owners, truncated := readSocketOwners(procRoot, collector.processes, 1000)
	if truncated {
		t.Fatal("readSocketOwners unexpectedly truncated below the configured limit")
	}
	if owner, ok := owners["909090"]; !ok || owner.key.pid != 777 {
		t.Fatalf("late socket descriptor was not mapped: owners=%#v", owners)
	}
}

func TestReadSocketOwnersReportsPerProcessBound(t *testing.T) {
	procRoot := filepath.Join(t.TempDir(), "proc")
	createProc(t, procRoot, 778, 1000, 1, []string{"curl"}, "/tmp", "")
	fdRoot := filepath.Join(procRoot, "778", "fd")
	for i := 0; i < 4097; i++ {
		if err := os.Symlink("pipe:[123]", filepath.Join(fdRoot, "x"+strconv.Itoa(i))); err != nil {
			t.Fatal(err)
		}
	}
	collector := NewLinuxCollector(LinuxOptions{
		ProcRoot: procRoot, AuthLogPath: filepath.Join(t.TempDir(), "missing"),
		PasswdPath: filepath.Join(t.TempDir(), "missing"),
	})
	collector.processes = map[procKey]procInfo{
		{pid: 778, start: 1}: {key: procKey{pid: 778, start: 1}},
	}
	_, truncated := readSocketOwners(procRoot, collector.processes, 10000)
	if !truncated {
		t.Fatal("readSocketOwners did not report its per-process descriptor bound")
	}
}

func TestLinuxCollectorRefreshesAccountNames(t *testing.T) {
	root := t.TempDir()
	procRoot := filepath.Join(root, "proc")
	if err := os.MkdirAll(filepath.Join(procRoot, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	passwd := filepath.Join(root, "passwd")
	if err := os.WriteFile(passwd, []byte("alice:x:1000:1000::/home/alice:/bin/bash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	authPath := filepath.Join(root, "secure")
	if err := os.WriteFile(authPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	collector := NewLinuxCollector(LinuxOptions{
		ProcRoot: procRoot, AuthLogPath: authPath, PasswdPath: passwd,
		Now: func() time.Time { return now },
	})
	if _, _, err := collector.PollOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(passwd, []byte("alice:x:1000:1000::/home/alice:/bin/bash\nbob:x:2000:2000::/home/bob:/bin/bash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	createProc(t, procRoot, 401, 2000, 1, []string{"id"}, "/tmp", "")
	records, _, err := collector.PollOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		if record.Kind == v1.EventKindProcessExec && record.Process != nil && record.Process.PID == 401 {
			if record.Actor == nil || record.Actor.Username != "bob" {
				t.Fatalf("actor = %+v, want bob", record.Actor)
			}
			if record.Actor.AccountSource != identity.SourceLocal {
				t.Fatalf("account source = %q, want local", record.Actor.AccountSource)
			}
			return
		}
	}
	t.Fatalf("missing process.exec record: %+v", records)
}

func TestLinuxCollectorResolvesADProcessUIDWithAccountSource(t *testing.T) {
	root := t.TempDir()
	procRoot := filepath.Join(root, "proc")
	if err := os.MkdirAll(filepath.Join(procRoot, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	passwd := filepath.Join(root, "passwd")
	if err := os.WriteFile(passwd, []byte("root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	nsswitch := filepath.Join(root, "nsswitch.conf")
	if err := os.WriteFile(nsswitch, []byte("passwd: files sss\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	authPath := filepath.Join(root, "secure")
	if err := os.WriteFile(authPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	accounts := identity.NewResolver(identity.Options{
		PasswdPath:   passwd,
		NSSwitchPath: nsswitch,
		Runner: fixtureDirectoryRunner{outputs: map[string]string{
			"getent passwd 1423602104": "linyiyao:x:1423602104:1423602104::/home/linyiyao:/bin/bash\n",
		}},
	})
	collector := NewLinuxCollector(LinuxOptions{
		ProcRoot: procRoot, AuthLogPath: authPath, PasswdPath: passwd, Accounts: accounts,
	})
	if _, _, err := collector.PollOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	createProc(t, procRoot, 777, 1423602104, 1, []string{"curl", "https://example.com/upload"}, "/home/linyiyao", "")
	records, _, err := collector.PollOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		if record.Kind == v1.EventKindProcessExec && record.Process != nil && record.Process.PID == 777 {
			if record.Actor == nil || record.Actor.Username != "linyiyao" ||
				record.Actor.AccountSource != identity.SourceAD || record.Actor.UID != 1423602104 {
				t.Fatalf("resolved AD actor = %+v", record.Actor)
			}
			return
		}
	}
	t.Fatalf("missing resolved process.exec record: %+v", records)
}

func TestArchiveToolsRetainExtendedArgumentsAndRedactPasswords(t *testing.T) {
	procRoot := filepath.Join(t.TempDir(), "proc")
	resolve := func(uid uint32) identity.Account {
		return identity.Account{UID: uid, Username: "engineer", Source: identity.SourceAD, Known: true}
	}

	tarArgs := []string{"/usr/bin/tar", "-cf", "-"}
	for index := 0; index < 40; index++ {
		tarArgs = append(tarArgs, "/data/project/rtl/file_"+strconv.Itoa(index)+".v")
	}
	createProc(t, procRoot, 501, 1423602134, 1, tarArgs, "/data/project", "")
	if err := os.Remove(filepath.Join(procRoot, "501", "exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/bin/tar", filepath.Join(procRoot, "501", "exe")); err != nil {
		t.Fatal(err)
	}
	tar, err := readProcessWithLookup(procRoot, 501, DefaultMaxArgs, DefaultMaxArgBytes, resolve)
	if err != nil {
		t.Fatal(err)
	}
	if len(tar.process.Args) != len(tarArgs) || strings.Join(tar.process.Args, "\x00") != strings.Join(tarArgs, "\x00") {
		t.Fatalf("tar args len=%d, want %d: %#v", len(tar.process.Args), len(tarArgs), tar.process.Args)
	}

	zipArgs := []string{"/usr/bin/zip", "-P", "do-not-store-this", "-r", "/tmp/review.zip", "/data/project/rtl"}
	createProc(t, procRoot, 502, 1423602134, 1, zipArgs, "/data/project", "")
	if err := os.Remove(filepath.Join(procRoot, "502", "exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/bin/zip", filepath.Join(procRoot, "502", "exe")); err != nil {
		t.Fatal(err)
	}
	zip, err := readProcessWithLookup(procRoot, 502, DefaultMaxArgs, DefaultMaxArgBytes, resolve)
	if err != nil {
		t.Fatal(err)
	}
	if len(zip.process.Args) != len(zipArgs) || zip.process.Args[2] != "[REDACTED]" {
		t.Fatalf("zip args were truncated or password leaked: %#v", zip.process.Args)
	}
	if zip.process.Args[4] != "/tmp/review.zip" || zip.process.Args[5] != "/data/project/rtl" {
		t.Fatalf("zip paths were not preserved: %#v", zip.process.Args)
	}
}

func createProc(t *testing.T, procRoot string, pid, uid, ppid int, args []string, cwd, inode string) {
	t.Helper()
	base := filepath.Join(procRoot, strconv.Itoa(pid))
	fdDir := filepath.Join(base, "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stat := strconv.Itoa(pid) + " (curl) S " + strconv.Itoa(ppid) + " " + strconv.Itoa(pid) + " " + strconv.Itoa(pid) +
		" 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 " + strconv.Itoa(pid*1000) + "\n"
	if err := os.WriteFile(filepath.Join(base, "stat"), []byte(stat), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "status"), []byte("Name:\tcurl\nUid:\t"+strconv.Itoa(uid)+"\t"+strconv.Itoa(uid)+"\t"+strconv.Itoa(uid)+"\t"+strconv.Itoa(uid)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmdline := strings.Join(args, "\x00") + "\x00"
	if err := os.WriteFile(filepath.Join(base, "cmdline"), []byte(cmdline), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "comm"), []byte("curl\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("/usr/bin/curl", filepath.Join(base, "exe"))
	if cwd != "" {
		_ = os.Symlink(cwd, filepath.Join(base, "cwd"))
	}
	if inode != "" {
		if err := os.Symlink("socket:["+inode+"]", filepath.Join(fdDir, "3")); err != nil {
			t.Fatal(err)
		}
	}
}
