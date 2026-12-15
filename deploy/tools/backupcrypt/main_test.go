package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestRoundTripAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{0x42}, 32)
	input := filepath.Join(dir, "input")
	encrypted := filepath.Join(dir, "backup.gcm")
	decrypted := filepath.Join(dir, "output")
	want := []byte("encrypted backup test payload")
	if err := os.WriteFile(input, want, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := encryptWithSalt(key, want, encrypted); err != nil {
		t.Fatal(err)
	}
	if err := decryptFile(key, encrypted, decrypted); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(decrypted)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("round trip mismatch: %v", err)
	}
	raw, _ := os.ReadFile(encrypted)
	raw[len(raw)-1] ^= 0x01
	_ = os.WriteFile(encrypted, raw, 0o600)
	if err := decryptFile(key, encrypted, decrypted); err == nil {
		t.Fatal("tampered ciphertext decrypted")
	}
}

func TestWrongKeyFails(t *testing.T) {
	dir := t.TempDir()
	encrypted := filepath.Join(dir, "backup.gcm")
	if err := encryptWithSalt(bytes.Repeat([]byte{1}, 32), []byte("payload"), encrypted); err != nil {
		t.Fatal(err)
	}
	if err := decryptFile(bytes.Repeat([]byte{2}, 32), encrypted, filepath.Join(dir, "out")); err == nil {
		t.Fatal("wrong key decrypted backup")
	}
}
