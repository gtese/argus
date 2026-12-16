package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gtese/argus/agent/internal/state"
)

func TestReadEnrollmentTokenFromPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("one-time-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readEnrollmentToken("", path)
	if err != nil {
		t.Fatal(err)
	}
	if got != "one-time-token" {
		t.Fatalf("token = %q", got)
	}
}

func TestReadEnrollmentTokenRejectsLooseFileAndConflictingFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("token"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readEnrollmentToken("", path); err == nil || !strings.Contains(err.Error(), "no group or other permissions") {
		t.Fatalf("loose token file error = %v", err)
	}
	if _, err := readEnrollmentToken("inline", path); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("conflicting token flags error = %v", err)
	}
}

func TestEnrollRejectsExistingStateBeforeUsingTokenOrNetwork(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"device.key", "device.crt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("existing"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// A missing token would be reported next if the local-state check did not
	// stop the command first. No enrollment server is configured or contacted.
	err := runEnroll([]string{
		"--state-dir", dir,
		"--server", "https://127.0.0.1:1",
	})
	if !errors.Is(err, state.ErrAlreadyEnrolled) {
		t.Fatalf("runEnroll() error = %v, want ErrAlreadyEnrolled", err)
	}
}
