package state

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func testEnrollmentKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestReplaceEnrollmentPersistsNewCredentials(t *testing.T) {
	store := New(t.TempDir())
	oldKey, _ := testEnrollmentKey(t)
	if err := store.SaveEnrollment("device-1", oldKey, []byte("old-cert"), []byte("old-ca")); err != nil {
		t.Fatal(err)
	}
	newKey, _ := testEnrollmentKey(t)
	if err := store.ReplaceEnrollment("device-1", newKey, []byte("new-cert"), []byte("new-ca")); err != nil {
		t.Fatal(err)
	}
	got, err := store.LoadEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	if !got.PrivateKey.Equal(newKey) || string(got.CertPEM) != "new-cert" || string(got.CAPEM) != "new-ca" {
		t.Fatal("renewed enrollment was not loaded")
	}
	for _, name := range []string{".renew-in-progress", ".renew-backup-device.key", ".renew-backup-device.crt", ".renew-backup-ca.crt"} {
		if _, err := os.Stat(filepath.Join(store.Dir, name)); err == nil {
			t.Fatalf("journal artifact remains: %s", name)
		}
	}
}

func TestLoadEnrollmentRecoversInterruptedReplacement(t *testing.T) {
	store := New(t.TempDir())
	oldKey, oldKeyPEM := testEnrollmentKey(t)
	if err := store.SaveEnrollment("device-1", oldKey, []byte("old-cert"), []byte("old-ca")); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		".renew-backup-device.key": oldKeyPEM,
		".renew-backup-device.crt": []byte("old-cert"),
		".renew-backup-ca.crt":     []byte("old-ca"),
		".renew-in-progress":       []byte("v1\n"),
	} {
		if err := os.WriteFile(filepath.Join(store.Dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(store.Dir, "device.key"), []byte("partial-new-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.Dir, "device.crt"), []byte("new-cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := store.LoadEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	if !got.PrivateKey.Equal(oldKey) || string(got.CertPEM) != "old-cert" || string(got.CAPEM) != "old-ca" {
		t.Fatal("interrupted renewal did not restore the old credential set")
	}
	if _, err := os.Stat(filepath.Join(store.Dir, ".renew-in-progress")); !os.IsNotExist(err) {
		t.Fatal("renewal journal was not cleared")
	}
}
