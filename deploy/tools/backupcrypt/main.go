package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	magic      = "ARGUSBK1"
	saltSize   = 32
	nonceSize  = 12
	keySize    = 32
	maxKeySize = 4096
)

func main() {
	if len(os.Args) != 5 || (os.Args[1] != "encrypt" && os.Args[1] != "decrypt") {
		fmt.Fprintln(os.Stderr, "usage: argus-backup-crypt <encrypt|decrypt> <key-file> <input-file> <output-file>")
		os.Exit(2)
	}
	key, err := readKey(os.Args[2])
	if err != nil {
		fail(err)
	}
	var operationErr error
	if os.Args[1] == "encrypt" {
		operationErr = encryptFile(key, os.Args[3], os.Args[4])
	} else {
		operationErr = decryptFile(key, os.Args[3], os.Args[4])
	}
	if operationErr != nil {
		fail(operationErr)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "argus-backup-crypt:", err)
	os.Exit(1)
}

func readKey(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("stat key: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("backup key must be a regular file with mode 0600 or stricter")
	}
	if info.Size() <= 0 || info.Size() > maxKeySize {
		return nil, errors.New("backup key file has invalid size")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(string(raw))
	decoded, err := hex.DecodeString(text)
	if err != nil {
		decoded, err = base64.StdEncoding.DecodeString(text)
	}
	if err != nil || len(decoded) != keySize {
		return nil, errors.New("backup key must encode exactly 32 bytes as hex or base64")
	}
	return decoded, nil
}

func deriveKey(master, salt []byte) []byte {
	extract := hmac.New(sha256.New, salt)
	_, _ = extract.Write(master)
	prk := extract.Sum(nil)
	expand := hmac.New(sha256.New, prk)
	_, _ = expand.Write([]byte("argus-backup-v1"))
	_, _ = expand.Write([]byte{1})
	return expand.Sum(nil)
}

func encryptFile(key []byte, input, output string) error {
	plaintext, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	return encryptWithSalt(key, plaintext, output)
}

func encryptWithSalt(key, plaintext []byte, output string) error {
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	block, err := aes.NewCipher(deriveKey(key, salt))
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, []byte(magic))
	header := append([]byte(magic), salt...)
	header = append(header, nonce...)
	return writeAtomic(output, append(header, ciphertext...))
}

func decryptFile(key []byte, input, output string) error {
	raw, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	headerLen := len(magic) + saltSize + nonceSize
	if len(raw) <= headerLen || string(raw[:len(magic)]) != magic {
		return errors.New("encrypted backup has an invalid header")
	}
	salt := raw[len(magic) : len(magic)+saltSize]
	nonce := raw[len(magic)+saltSize : headerLen]
	block, err := aes.NewCipher(deriveKey(key, salt))
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	plaintext, err := gcm.Open(nil, nonce, raw[headerLen:], []byte(magic))
	if err != nil {
		return errors.New("backup decryption or authentication failed")
	}
	return writeAtomic(output, plaintext)
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".argus-backup-crypt-*")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempName, path); err != nil {
		return err
	}
	if directory, err := os.Open(dir); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	return nil
}

// FileManifest is the metadata written next to an encrypted backup.
type FileManifest struct {
	Version   int    `json:"version"`
	Algorithm string `json:"algorithm"`
	Payload   string `json:"payload"`
	CreatedAt string `json:"created_at"`
	Encrypted bool   `json:"encrypted"`
	Metadata  any    `json:"metadata,omitempty"`
}

func encodeManifest(manifest FileManifest) ([]byte, error) {
	return json.MarshalIndent(manifest, "", "  ")
}
