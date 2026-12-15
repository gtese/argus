package state

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSaveAndLoadEnrollmentWithPrivatePermissions(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveEnrollment("device-1", key, []byte("cert"), []byte("ca")); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.LoadEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.DeviceID != "device-1" || loaded.PrivateKey.D.Cmp(key.D) != 0 {
		t.Fatalf("unexpected enrollment: %+v", loaded)
	}
	for _, name := range []string{"device.key", "device.crt", "ca.crt", "device-id"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %o, want 600", name, info.Mode().Perm())
		}
	}
	if err := store.SaveEnrollment("device-2", key, []byte("cert"), []byte("ca")); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("second SaveEnrollment error = %v, want ErrAlreadyEnrolled", err)
	}
}

func TestCursorDefaultsAndPersists(t *testing.T) {
	store := New(t.TempDir())
	cursor, err := store.LoadCursor()
	if err != nil {
		t.Fatal(err)
	}
	if cursor.NextSequence != 1 || cursor.PrevHash != "" {
		t.Fatalf("initial cursor = %+v", cursor)
	}
	want := Cursor{NextSequence: 8, PrevHash: "abc"}
	if err := store.SaveCursor(want); err != nil {
		t.Fatal(err)
	}
	got, err := store.LoadCursor()
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("cursor = %+v, want %+v", got, want)
	}
}
