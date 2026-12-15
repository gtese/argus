package behavior

import (
	"os"
	"strings"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func TestAuthTailerParsesAndRedactsSudo(t *testing.T) {
	path := t.TempDir() + "/secure"
	initial := "" +
		"Dec 15 10:00:01 host sshd[10]: Accepted publickey for alice from 172.16.50.20 port 4242 ssh2: RSA SHA256:abc\n" +
		"Dec 15 10:00:02 host sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/curl --token=supersecret https://example.test/upload\n"
	if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	tailer := newAuthTailer(path, true)
	now := time.Date(2026, 12, 15, 10, 0, 3, 0, time.UTC)
	records, err := tailer.poll(now)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 {
		t.Fatalf("len(records) = %d, want 2", len(records))
	}
	if records[0].Kind != v1.EventKindSessionStart || records[0].Actor.Username != "alice" {
		t.Fatalf("unexpected login record: %+v", records[0])
	}
	if records[1].Kind != v1.EventKindSudoExec || records[1].Process == nil {
		t.Fatalf("unexpected sudo record: %+v", records[1])
	}
	for _, arg := range records[1].Process.Args {
		if strings.Contains(arg, "supersecret") {
			t.Fatalf("sudo secret leaked in args: %#v", records[1].Process.Args)
		}
	}
}

func TestAuthTailerReportsFailureDisconnectAndRotation(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/secure"
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tailer := newAuthTailer(path, true)
	if _, err := tailer.poll(time.Now()); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = file.WriteString("Dec 15 10:01:01 host sshd[10]: Failed password for invalid user bob from 203.0.113.8 port 5000 ssh2\n")
	_ = file.Close()
	records, err := tailer.poll(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].Kind != v1.EventKindAuthFailure {
		t.Fatalf("unexpected failure records: %+v", records)
	}

	rotated := dir + "/secure.new"
	if err := os.WriteFile(rotated, []byte("Dec 15 10:02:00 host sshd[10]: Disconnected from user bob 203.0.113.8 port 5000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(rotated, path); err != nil {
		t.Fatal(err)
	}
	records, err = tailer.poll(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].Kind != v1.EventKindSessionEnd {
		t.Fatalf("unexpected rotated records: %+v", records)
	}
}

func TestAuthTailerCapsUnterminatedLine(t *testing.T) {
	path := t.TempDir() + "/secure"
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 20000)), 0o600); err != nil {
		t.Fatal(err)
	}
	tailer := newAuthTailer(path, true)
	if _, err := tailer.poll(time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(tailer.remainder) > 8192 {
		t.Fatalf("remainder grew to %d bytes", len(tailer.remainder))
	}
	if !tailer.truncated {
		t.Fatal("tailer did not mark truncated incomplete line")
	}
}
