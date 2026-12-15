package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
