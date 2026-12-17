package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadEnrollmentTokenRequiresPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("one-time-token\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readEnrollmentToken("", path); err == nil || !strings.Contains(err.Error(), "permissions") {
		t.Fatalf("group-readable token error = %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	token, err := readEnrollmentToken("", path)
	if err != nil || token != "one-time-token" {
		t.Fatalf("token = %q, err=%v", token, err)
	}
}

func TestRetryDelayIsBounded(t *testing.T) {
	if got := retryDelay(2*time.Second, time.Minute); got != 4*time.Second {
		t.Fatalf("retry delay = %s", got)
	}
	if got := retryDelay(45*time.Second, time.Minute); got != time.Minute {
		t.Fatalf("bounded retry delay = %s", got)
	}
}
