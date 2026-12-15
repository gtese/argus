package vault

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestEncryptDecryptUsesCredentialIDAsAAD(t *testing.T) {
	v, err := New(hex.EncodeToString(bytes.Repeat([]byte{0x42}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("temporary-super-secret")
	ciphertext, nonce, err := v.Encrypt("credential-1", plaintext)
	if err != nil {
		t.Fatal(err)
	}
	got, err := v.Decrypt("credential-1", ciphertext, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("Decrypt() = %q", got)
	}
	if _, err := v.Decrypt("credential-2", ciphertext, nonce); err == nil {
		t.Fatal("ciphertext decrypted under a different credential id")
	}
	ciphertext[0] ^= 0xff
	if _, err := v.Decrypt("credential-1", ciphertext, nonce); err == nil {
		t.Fatal("tampered ciphertext decrypted")
	}
}

func TestNewRejectsWrongKeyLength(t *testing.T) {
	if _, err := New("abcd"); err == nil {
		t.Fatal("short key accepted")
	}
}
