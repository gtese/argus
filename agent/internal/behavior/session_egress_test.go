package behavior

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gtese/argus/agent/internal/identity"
	v1 "github.com/gtese/argus/contracts/v1"
)

const sessionSSFixture = `ESTAB 0 0 172.16.50.135:22 172.16.10.253:53337 users:(("sshd",pid=4100,fd=4))
	 cubic bytes_sent:2529 bytes_received:3130
ESTAB 0 0 172.16.50.135:21 10.1.1.25:40222 users:(("vsftpd",pid=4200,fd=5))
	 cubic bytes_sent:4096 bytes_received:512
ESTAB 0 0 [::ffff:172.16.50.135]:3389 [::ffff:172.16.10.253]:52040 users:(("xrdp",pid=4300,fd=6))
	 cubic bytes_sent:20550841 bytes_received:616227
ESTAB 0 0 172.16.50.135:5901 192.168.9.50:51000 users:(("Xvnc",pid=4400,fd=7))
	 cubic bytes_sent:8192 bytes_received:1024
ESTAB 0 0 172.16.50.135:443 192.168.9.50:51001
	 cubic bytes_sent:999999 bytes_received:1
`

func TestParseSSSessionSamplesRecognizesRemoteServicePorts(t *testing.T) {
	samples := parseSSSessionSamples([]byte(sessionSSFixture))
	if len(samples) != 5 {
		t.Fatalf("samples = %d, want 5", len(samples))
	}
	want := []struct {
		protocol string
		port     uint16
		bytes    uint64
		pid      int
	}{
		{"ssh", 22, 2529, 4100},
		{"ftp", 21, 4096, 4200},
		{"rdp", 3389, 20550841, 4300},
		{"vnc", 5901, 8192, 4400},
		{"", 443, 999999, 0},
	}
	for i, expected := range want {
		sample := samples[i]
		if sessionProtocol(sample.LocalPort, sample.ProcessName) != expected.protocol {
			t.Errorf("[%d] protocol = %q, want %q", i, sessionProtocol(sample.LocalPort, sample.ProcessName), expected.protocol)
		}
		if sample.LocalPort != expected.port || sample.BytesSent != expected.bytes || sample.ProcessPID != expected.pid {
			t.Errorf("[%d] sample = %#v, want port=%d bytes=%d pid=%d", i, sample, expected.port, expected.bytes, expected.pid)
		}
	}
	if samples[2].RemoteIP != "172.16.10.253" || samples[2].RemotePort != 52040 {
		t.Fatalf("mapped IPv6 endpoint not normalized: %#v", samples[2])
	}
}

func TestSessionProtocolRecognizesFTPDataSocketByProcess(t *testing.T) {
	if got := sessionProtocol(50000, "vsftpd"); got != "ftp" {
		t.Fatalf("sessionProtocol(50000, vsftpd) = %q, want ftp", got)
	}
}

func TestRemoteSessionEgressAggregatesDeltaAndAttributesSSHUser(t *testing.T) {
	now := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)
	first := strings.Replace(sessionSSFixture, "bytes_sent:2529", "bytes_sent:1000", 1)
	second := strings.Replace(sessionSSFixture, "bytes_sent:2529", "bytes_sent:1800", 1)
	outputs := [][]byte{[]byte(first), []byte(second)}
	passwd := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(passwd, []byte("alice:x:1000:1000::/home/alice:/bin/bash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	collector := NewLinuxCollector(LinuxOptions{
		SessionEgress: true,
		SessionSource: func(context.Context) ([]byte, error) {
			value := outputs[0]
			outputs = outputs[1:]
			return value, nil
		},
		Now:              func() time.Time { return now },
		ReadExistingAuth: false,
		Accounts: identity.NewLocalResolver(identity.Options{
			PasswdPath: passwd, Now: func() time.Time { return now },
		}),
	})
	collector.processes = map[procKey]procInfo{
		{pid: 4100, start: 1}: {
			key:     procKey{pid: 4100, start: 1},
			process: v1.Process{PID: 4100, PPID: 1, Executable: "/usr/sbin/sshd"},
		},
		{pid: 4101, start: 2}: {
			key:     procKey{pid: 4101, start: 2},
			process: v1.Process{PID: 4101, PPID: 4100, Executable: "/usr/libexec/openssh/sftp-server"},
		},
	}
	collector.sessionTransferFiles[4100] = []transferFileMetadata{{
		Name: "report.txt", Size: 7873, SizeKnown: true, Observed: now,
	}}
	auth := []Record{{
		Kind:  v1.EventKindSessionStart,
		Actor: &v1.Actor{Username: "alice"},
		Attributes: map[string]string{
			"source_ip": "172.16.10.253", "source_port": "53337",
		},
	}}
	collector.updateSessionUsers(auth)
	records, reasons := collector.pollRemoteSessions(context.Background(), now, auth)
	if len(reasons) != 0 {
		t.Fatalf("unexpected reasons: %v", reasons)
	}
	if len(records) != 1 {
		t.Fatalf("records = %d, want only the process-confirmed SSH file-transfer session", len(records))
	}
	var ssh *Record
	for index := range records {
		if records[index].Attributes["protocol"] == "ssh" {
			ssh = &records[index]
		}
	}
	if ssh == nil {
		t.Fatal("SSH session record missing")
	}
	if ssh.Actor.Username != "alice" || ssh.Attributes["account_source"] != "auth_log" {
		t.Fatalf("SSH attribution = %#v / %#v", ssh.Actor, ssh.Attributes)
	}
	if ssh.Actor.AccountSource != identity.SourceLocal || ssh.Actor.UID != 1000 {
		t.Fatalf("SSH account identity = %+v", ssh.Actor)
	}
	if ssh.Attributes["bytes_out_delta"] != "1000" || ssh.Attributes["content_visibility"] != "unsupported" {
		t.Fatalf("SSH attributes = %#v", ssh.Attributes)
	}
	if ssh.Attributes["file_transfer_confirmed"] != "true" ||
		ssh.Attributes["transfer_process"] != "sftp-server" ||
		ssh.Attributes["audit_level"] != "file_transfer_confirmed" {
		t.Fatalf("SSH transfer evidence = %#v", ssh.Attributes)
	}
	if ssh.Attributes["file_name"] != "report.txt" || ssh.Attributes["file_size_bytes"] != "7873" {
		t.Fatalf("SSH file metadata = %#v", ssh.Attributes)
	}
	now = now.Add(30 * time.Second)
	next, _ := collector.pollRemoteSessions(context.Background(), now, nil)
	var nextSSH *Record
	for index := range next {
		if next[index].Attributes["protocol"] == "ssh" {
			nextSSH = &next[index]
		}
	}
	if nextSSH == nil || nextSSH.Attributes["bytes_out_delta"] != "800" || nextSSH.Attributes["bytes_out_total"] != "1800" {
		t.Fatalf("second SSH sample = %#v", nextSSH)
	}
	if nextSSH.Flow.BytesOut != 800 || nextSSH.Flow.DurationMillis != 30000 {
		t.Fatalf("second SSH flow = %#v", nextSSH.Flow)
	}
}

func TestRemoteSessionRawProtocolTrafficIsNotAuditedWithoutTransferProcess(t *testing.T) {
	collector := NewLinuxCollector(LinuxOptions{
		SessionEgress: true,
		SessionSource: func(context.Context) ([]byte, error) {
			return []byte(sessionSSFixture), nil
		},
	})
	records, reasons := collector.pollRemoteSessions(context.Background(), time.Now(), nil)
	if len(reasons) != 0 || len(records) != 0 {
		t.Fatalf("raw SSH/RDP/VNC traffic produced audit records: records=%#v reasons=%v", records, reasons)
	}
}

func TestShortFileTransferLeavesConfirmedProcessHint(t *testing.T) {
	now := time.Date(2026, 12, 16, 3, 0, 0, 0, time.UTC)
	sshd := procInfo{
		key:     procKey{pid: 4100, start: 1},
		process: v1.Process{PID: 4100, PPID: 1, Executable: "/usr/sbin/sshd"},
	}
	scp := procInfo{
		key: procKey{pid: 4101, start: 2},
		process: v1.Process{
			PID: 4101, PPID: 4100, Executable: "/usr/bin/scp",
			Args: []string{"/usr/bin/scp", "/data/report.txt", "client:/tmp/"},
		},
	}
	polls := 0
	collector := NewLinuxCollector(LinuxOptions{
		SessionEgress: true,
		SessionSource: func(context.Context) ([]byte, error) {
			polls++
			if polls == 1 {
				return []byte(sessionSSFixture), nil
			}
			return []byte(strings.Replace(sessionSSFixture, "bytes_sent:2529", "bytes_sent:3000", 1)), nil
		},
		Now: func() time.Time { return now },
	})
	collector.processes = map[procKey]procInfo{sshd.key: sshd, scp.key: scp}
	collector.noteSessionFileTransfer(scp, now)
	// The short-lived transfer process has exited before the periodic poll.
	delete(collector.processes, scp.key)
	records, reasons := collector.pollRemoteSessions(context.Background(), now.Add(30*time.Second), nil)
	if len(reasons) != 0 || len(records) != 1 ||
		records[0].Attributes["transfer_process"] != "scp" ||
		records[0].Attributes["file_transfer_confirmed"] != "true" ||
		records[0].Attributes["transfer_args"] != `["/usr/bin/scp","/data/report.txt","client:/tmp/"]` {
		t.Fatalf("short transfer hint was not retained: records=%#v reasons=%v", records, reasons)
	}
	after, reasons := collector.pollRemoteSessions(context.Background(), now.Add(time.Minute), nil)
	if len(reasons) != 0 || len(after) != 0 {
		t.Fatalf("one-shot transfer hint attributed later terminal traffic: records=%#v reasons=%v", after, reasons)
	}
}

func TestTarTransferKeepsCommandArgumentsOnProcessAndEgressEvents(t *testing.T) {
	now := time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)
	args := []string{"/usr/bin/tar", "-C", "/data/research", "-czf", "-", "rtl", "verification"}
	collector := NewLinuxCollector(LinuxOptions{
		SessionEgress: true,
		SessionSource: func(context.Context) ([]byte, error) {
			return []byte(strings.Replace(sessionSSFixture, "bytes_sent:2529", "bytes_sent:4096", 1)), nil
		},
		Now: func() time.Time { return now },
	})
	sshd := procInfo{
		key:     procKey{pid: 4100, start: 1},
		process: v1.Process{PID: 4100, PPID: 1, Executable: "/usr/sbin/sshd"},
	}
	tar := procInfo{
		key: procKey{pid: 4102, start: 3},
		actor: v1.Actor{
			UID: 1423602134, EUID: 1423602134, Username: "wangzi", AccountSource: identity.SourceAD,
		},
		process: v1.Process{PID: 4102, PPID: 4100, Executable: "/usr/bin/tar", Args: args},
	}
	collector.processes = map[procKey]procInfo{sshd.key: sshd, tar.key: tar}
	collector.noteSessionFileTransfer(tar, now)

	execRecords := filterSessionFocused([]Record{{
		Kind: v1.EventKindProcessExec, Actor: cloneActor(tar.actor), Process: cloneProcess(tar.process),
	}})
	if len(execRecords) != 1 || strings.Join(execRecords[0].Process.Args, "\x00") != strings.Join(args, "\x00") {
		t.Fatalf("tar process.exec arguments were filtered or changed: %#v", execRecords)
	}

	records, reasons := collector.pollRemoteSessions(context.Background(), now, nil)
	if len(reasons) != 0 || len(records) != 1 {
		t.Fatalf("tar records=%#v reasons=%v", records, reasons)
	}
	record := records[0]
	if record.Attributes["transfer_process"] != "tar" ||
		record.Attributes["transfer_args"] != `["/usr/bin/tar","-C","/data/research","-czf","-","rtl","verification"]` {
		t.Fatalf("tar egress evidence = %#v", record.Attributes)
	}

	zip := procInfo{
		key:   procKey{pid: 4103, start: 4},
		actor: tar.actor,
		process: v1.Process{
			PID: 4103, PPID: 4100, Executable: "/usr/bin/zip",
			Args: []string{"/usr/bin/zip", "-r", "/tmp/review.zip", "/data/research"},
		},
	}
	kept := filterSessionFocused([]Record{{
		Kind: v1.EventKindProcessExec, Actor: cloneActor(zip.actor), Process: cloneProcess(zip.process),
	}})
	if len(kept) != 1 || kept[0].Process.Executable != "/usr/bin/zip" {
		t.Fatalf("zip process.exec was filtered: %#v", kept)
	}
}

func TestRemoteTransferDirectionSeparatesUploadsFromReturns(t *testing.T) {
	tests := []struct {
		name    string
		process string
		args    []string
		want    v1.TransferDirection
	}{
		{"rsync receiver", "rsync", []string{"rsync", "--server", "-logDtpr", ".", "/data/dest"}, v1.TransferDirectionInbound},
		{"rsync sender", "rsync", []string{"rsync", "--server", "--sender", "-logDtpr", "/data/source", "."}, v1.TransferDirectionReturn},
		{"tar stdout with leading dir", "tar", []string{"tar", "-C", "/data/job", "-czf", "-", "results"}, v1.TransferDirectionReturn},
		{"tar old style stdout", "tar", []string{"tar", "czf", "-", "--", "proof.json", "results"}, v1.TransferDirectionReturn},
		{"tar stdin extract", "tar", []string{"tar", "xzf", "-"}, v1.TransferDirectionInbound},
		{"tar local extract", "tar", []string{"tar", "-xzf", "/tmp/input.tar.gz"}, v1.TransferDirectionInbound},
		{"tar local archive", "tar", []string{"tar", "-czf", "/tmp/out.tar.gz", "results"}, v1.TransferDirectionInbound},
		{"scp receiver", "scp", []string{"scp", "-t", "/data/dest"}, v1.TransferDirectionInbound},
		{"scp sender", "scp", []string{"scp", "-f", "/data/source"}, v1.TransferDirectionReturn},
		{"zip local archive", "zip", []string{"zip", "-r", "/tmp/review.zip", "/data/source"}, v1.TransferDirectionInbound},
		{"zip stdout", "zip", []string{"zip", "-r", "-", "/data/source"}, v1.TransferDirectionReturn},
		{"unknown preserved", "sftp-server", []string{"/usr/libexec/openssh/sftp-server"}, v1.TransferDirectionUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := v1.RemoteTransferDirection(test.process, test.args); got != test.want {
				t.Fatalf("direction = %s, want %s for %#v", got, test.want, test.args)
			}
		})
	}
}

func TestRemoteSessionSuppressesRsyncReceiverButKeepsSenderReturn(t *testing.T) {
	now := time.Date(2026, 12, 23, 4, 0, 0, 0, time.UTC)
	first := strings.Replace(sessionSSFixture, "bytes_sent:2529", "bytes_sent:1000", 1)
	second := strings.Replace(sessionSSFixture, "bytes_sent:2529", "bytes_sent:1800", 1)
	outputs := [][]byte{[]byte(first), []byte(second)}
	collector := NewLinuxCollector(LinuxOptions{
		SessionEgress: true,
		SessionSource: func(context.Context) ([]byte, error) {
			value := outputs[0]
			outputs = outputs[1:]
			return value, nil
		},
		Now: func() time.Time { return now },
	})
	sshd := procInfo{
		key:     procKey{pid: 4100, start: 1},
		process: v1.Process{PID: 4100, PPID: 1, Executable: "/usr/sbin/sshd"},
	}
	rsync := procInfo{
		key:   procKey{pid: 4105, start: 5},
		actor: v1.Actor{UID: 1423602170, Username: "chenang", AccountSource: identity.SourceAD},
		process: v1.Process{
			PID: 4105, PPID: 4100, Executable: "/usr/bin/rsync",
			Args: []string{"rsync", "--server", "-logDtpr", ".", "/data/destination"},
		},
	}
	collector.processes = map[procKey]procInfo{sshd.key: sshd, rsync.key: rsync}
	records, reasons := collector.pollRemoteSessions(context.Background(), now, nil)
	if len(reasons) != 0 || len(records) != 0 {
		t.Fatalf("rsync receiver generated return evidence: records=%#v reasons=%v", records, reasons)
	}

	rsync.process.Args = []string{"rsync", "--server", "--sender", "-logDtpr", "/data/source", "."}
	collector.processes[rsync.key] = rsync
	records, reasons = collector.pollRemoteSessions(context.Background(), now.Add(30*time.Second), nil)
	if len(reasons) != 0 || len(records) != 1 ||
		records[0].Attributes["transfer_process"] != "rsync" ||
		!strings.Contains(records[0].Attributes["transfer_args"], "--sender") {
		t.Fatalf("rsync sender return was not retained: records=%#v reasons=%v", records, reasons)
	}
}

func TestRemoteSessionEgressSourceFailureIsDegradedNotFatal(t *testing.T) {
	collector := NewLinuxCollector(LinuxOptions{
		SessionEgress: true,
		SessionSource: func(context.Context) ([]byte, error) {
			return nil, context.DeadlineExceeded
		},
	})
	records, reasons := collector.pollRemoteSessions(context.Background(), time.Now(), nil)
	if len(records) != 0 || len(reasons) != 1 || reasons[0] != "remote_session_egress_unavailable" {
		t.Fatalf("records=%d reasons=%v", len(records), reasons)
	}
}

func TestSessionFocusedFilterDropsDaemonNoiseButKeepsUsersAndTransferTools(t *testing.T) {
	records := []Record{
		{Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 998}, Process: &v1.Process{Executable: "/usr/sbin/zabbix_agentd"}},
		{Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 1423602104}, Process: &v1.Process{Executable: "/usr/bin/scp"}},
		{Kind: v1.EventKindNetworkConnect, Actor: &v1.Actor{UID: 0}, Process: &v1.Process{Executable: "/usr/bin/curl"}},
		{Kind: v1.EventKindRemoteEgress, Actor: &v1.Actor{UID: 0}},
		{Kind: v1.EventKindSessionStart, Actor: &v1.Actor{Username: "alice"}},
		{Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 0}, Process: &v1.Process{Executable: "/usr/lib64/firefox/firefox"}},
	}
	filtered := filterSessionFocused(records)
	if len(filtered) != 5 {
		t.Fatalf("filtered records = %d, want 5: %#v", len(filtered), filtered)
	}
	for _, record := range filtered {
		if record.Process != nil && record.Process.Executable == "/usr/sbin/zabbix_agentd" {
			t.Fatal("daemon noise was not filtered")
		}
	}
}

func TestSessionFocusedFilterDropsSelfAndExitNoiseButKeepsSystemRisk(t *testing.T) {
	records := []Record{
		{Kind: v1.EventKindProcessExit, Actor: &v1.Actor{UID: 0}, Process: &v1.Process{Executable: "kworker/1:2"}},
		{Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 0}, Process: &v1.Process{
			Executable: "/usr/bin/cat", Cgroup: "/system.slice/argus-agent.service",
		}},
		{Kind: v1.EventKindNetworkConnect, Actor: &v1.Actor{UID: 987, Username: "zabbix"}, Process: &v1.Process{
			Executable: "/usr/sbin/zabbix_agentd", Cgroup: "/system.slice/zabbix-agent.service",
		}},
		{Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 0, Username: "root"}, Process: &v1.Process{
			Executable: "/usr/sbin/useradd", Args: []string{"useradd", "temporary"},
			Cgroup: "/user.slice/user-1000.slice/session-42.scope",
		}},
		{Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 48, Username: "apache"}, Process: &v1.Process{
			Executable: "/usr/bin/bash", Args: []string{"bash", "-c", "id"},
			Cgroup: "/system.slice/httpd.service",
		}},
		{Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 1000, Username: "engineer"}, Process: &v1.Process{
			Executable: "/eda/toolchain/bin/clang", Args: []string{"clang", "-c", "design.c"},
			Cgroup: "/user.slice/user-1000.slice/session-7.scope",
		}},
		{Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 1000, Username: "engineer"}, Process: &v1.Process{
			Executable: "/usr/bin/git", Args: []string{"git", "status"},
			Cgroup: "/user.slice/user-1000.slice/session-7.scope",
		}},
		{Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 1000, Username: "engineer"}, Process: &v1.Process{
			Executable: "/usr/bin/git", Args: []string{"git", "push", "origin", "main"},
			Cgroup: "/user.slice/user-1000.slice/session-7.scope",
		}},
	}
	filtered := filterSessionFocused(records)
	if len(filtered) != 4 {
		t.Fatalf("filtered records = %#v, want network, human-session, unknown-service, and git push", filtered)
	}
	if filtered[0].Kind != v1.EventKindNetworkConnect ||
		filtered[1].Process.Executable != "/usr/sbin/useradd" ||
		filtered[2].Process.Executable != "/usr/bin/bash" ||
		filtered[3].Process.Executable != "/usr/bin/git" {
		t.Fatalf("unexpected retained records: %#v", filtered)
	}
}

func TestSessionFocusedFilterDropsTrustedContainerBootstrapOnly(t *testing.T) {
	records := []Record{
		{Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 0}, Process: &v1.Process{
			Executable: "/usr/bin/runc", Cgroup: "/system.slice/containerd.service",
		}},
		{Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 0}, Process: &v1.Process{
			Executable: "/runc", Cgroup: "/system.slice/containerd.service",
		}},
		{Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 0}, Process: &v1.Process{
			Executable: "/usr/bin/containerd-shim-runc-v2", Cgroup: "/system.slice/containerd.service",
		}},
		{Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 0}, Process: &v1.Process{
			Executable: "/usr/bin/runc", Cgroup: "/system.slice/docker.service",
		}},
		{Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 0}, Process: &v1.Process{
			Executable: "/usr/bin/runc", Cgroup: "/user.slice/user-1000.slice/session-9.scope",
		}},
		{Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 0}, Process: &v1.Process{
			Executable: "/tmp/runc", Cgroup: "/system.slice/containerd.service",
		}},
		{Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 0}, Process: &v1.Process{
			Executable: "/usr/local/bin/app", Cgroup: "/system.slice/docker-012345.scope",
		}},
		{Kind: v1.EventKindNetworkConnect, Actor: &v1.Actor{UID: 0}, Process: &v1.Process{
			Executable: "/usr/bin/runc", Cgroup: "/system.slice/containerd.service",
		}},
	}
	filtered := filterSessionFocused(records)
	if len(filtered) != 4 {
		t.Fatalf("filtered records = %d, want 4: %#v", len(filtered), filtered)
	}
	kept := make([]string, 0, len(filtered))
	for _, record := range filtered {
		kept = append(kept, string(record.Kind)+":"+record.Process.Executable+":"+record.Process.Cgroup)
	}
	for _, expected := range []string{
		"process.exec:/usr/bin/runc:/user.slice/user-1000.slice/session-9.scope",
		"process.exec:/tmp/runc:/system.slice/containerd.service",
		"process.exec:/usr/local/bin/app:/system.slice/docker-012345.scope",
		"network.connect:/usr/bin/runc:/system.slice/containerd.service",
	} {
		found := false
		for _, value := range kept {
			if value == expected {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected record %q was filtered; kept=%v", expected, kept)
		}
	}
}
