package auth

import (
	"bytes"
	"testing"
	"time"
)

func TestSessionIssueAndParse(t *testing.T) {
	codec, err := NewSessionCodec(bytes.Repeat([]byte("s"), 32), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	issued, err := codec.Issue(now)
	if err != nil {
		t.Fatal(err)
	}
	if !issued.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("expiry = %v", issued.ExpiresAt)
	}
	hash, err := codec.Parse(issued.CookieToken)
	if err != nil {
		t.Fatal(err)
	}
	if hash != issued.TokenHash {
		t.Fatalf("parsed hash mismatch")
	}
	if _, err := codec.Parse(issued.CookieToken + "x"); err == nil {
		t.Fatal("tampered cookie accepted")
	}
}
