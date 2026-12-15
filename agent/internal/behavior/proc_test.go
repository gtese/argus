package behavior

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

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
