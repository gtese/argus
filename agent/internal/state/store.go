package state

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	v1 "github.com/gtese/argus/contracts/v1"
)

var ErrAlreadyEnrolled = errors.New("agent is already enrolled")

type Store struct {
	Dir string
}

type Enrollment struct {
	DeviceID   string
	PrivateKey *ecdsa.PrivateKey
	CertPEM    []byte
	CAPEM      []byte
}

type Cursor struct {
	NextSequence uint64 `json:"next_sequence"`
	PrevHash     string `json:"prev_hash"`
}

func New(dir string) *Store {
	return &Store{Dir: dir}
}

func (s *Store) Ensure() error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	return os.Chmod(s.Dir, 0o700)
}

func (s *Store) IsEnrolled() bool {
	_, keyErr := os.Stat(filepath.Join(s.Dir, "device.key"))
	_, certErr := os.Stat(filepath.Join(s.Dir, "device.crt"))
	return keyErr == nil && certErr == nil
}

func (s *Store) SaveEnrollment(deviceID string, key *ecdsa.PrivateKey, certPEM, caPEM []byte) error {
	if s.IsEnrolled() {
		return ErrAlreadyEnrolled
	}
	if err := s.Ensure(); err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	files := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"device.key", keyPEM, 0o600},
		{"device.crt", certPEM, 0o600},
		{"ca.crt", caPEM, 0o600},
		{"device-id", []byte(deviceID + "\n"), 0o600},
	}
	for _, file := range files {
		if err := atomicWrite(filepath.Join(s.Dir, file.name), file.data, file.mode); err != nil {
			return err
		}
	}
	return nil
}

// ReplaceEnrollment atomically advances a valid enrollment to a newly issued
// key and certificate. A small rollback journal is written before any live
// credential file changes and recovered at the start of LoadEnrollment.
func (s *Store) ReplaceEnrollment(deviceID string, key *ecdsa.PrivateKey, certPEM, caPEM []byte) error {
	if err := s.Ensure(); err != nil {
		return err
	}
	if _, err := s.LoadEnrollment(); err != nil {
		return fmt.Errorf("load current enrollment: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	current, err := os.ReadFile(filepath.Join(s.Dir, "device-id"))
	if err != nil {
		return fmt.Errorf("read device id: %w", err)
	}
	if string(current) != deviceID+"\n" && string(current) != deviceID {
		return errors.New("enrollment device id changed during renewal")
	}
	backups := []struct {
		name string
		mode os.FileMode
	}{
		{"device.key", 0o600},
		{"device.crt", 0o600},
		{"ca.crt", 0o600},
	}
	for _, backup := range backups {
		raw, err := os.ReadFile(filepath.Join(s.Dir, backup.name))
		if err != nil {
			return fmt.Errorf("read %s for renewal backup: %w", backup.name, err)
		}
		if err := atomicWrite(filepath.Join(s.Dir, ".renew-backup-"+backup.name), raw, backup.mode); err != nil {
			return err
		}
	}
	if err := atomicWrite(filepath.Join(s.Dir, ".renew-in-progress"), []byte("v1\n"), 0o600); err != nil {
		return err
	}
	replacement := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"device.key", keyPEM, 0o600},
		{"device.crt", certPEM, 0o600},
		{"ca.crt", caPEM, 0o600},
	}
	for _, file := range replacement {
		if err := atomicWrite(filepath.Join(s.Dir, file.name), file.data, file.mode); err != nil {
			_ = s.recoverInterruptedRenewal()
			return err
		}
	}
	if err := os.Remove(filepath.Join(s.Dir, ".renew-in-progress")); err != nil {
		_ = s.recoverInterruptedRenewal()
		return fmt.Errorf("finish renewal journal: %w", err)
	}
	if err := syncDir(s.Dir); err != nil {
		_ = s.recoverInterruptedRenewal()
		return err
	}
	for _, backup := range backups {
		_ = os.Remove(filepath.Join(s.Dir, ".renew-backup-"+backup.name))
	}
	_ = syncDir(s.Dir)
	return nil
}

func (s *Store) recoverInterruptedRenewal() error {
	marker := filepath.Join(s.Dir, ".renew-in-progress")
	if _, err := os.Lstat(marker); errors.Is(err, os.ErrNotExist) {
		for _, name := range []string{"device.key", "device.crt", "ca.crt"} {
			_ = os.Remove(filepath.Join(s.Dir, ".renew-backup-"+name))
		}
		return nil
	} else if err != nil {
		return fmt.Errorf("stat renewal journal: %w", err)
	}
	for _, file := range []struct {
		name string
		mode os.FileMode
	}{{"device.key", 0o600}, {"device.crt", 0o600}, {"ca.crt", 0o600}} {
		raw, err := os.ReadFile(filepath.Join(s.Dir, ".renew-backup-"+file.name))
		if err != nil {
			return fmt.Errorf("read renewal backup %s: %w", file.name, err)
		}
		if err := atomicWrite(filepath.Join(s.Dir, file.name), raw, file.mode); err != nil {
			return fmt.Errorf("restore renewal backup %s: %w", file.name, err)
		}
	}
	if err := os.Remove(marker); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove renewal journal: %w", err)
	}
	for _, name := range []string{"device.key", "device.crt", "ca.crt"} {
		_ = os.Remove(filepath.Join(s.Dir, ".renew-backup-"+name))
	}
	return syncDir(s.Dir)
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open directory for sync: %w", err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync directory: %w", err)
	}
	return nil
}

func (s *Store) LoadEnrollment() (Enrollment, error) {
	if err := s.recoverInterruptedRenewal(); err != nil {
		return Enrollment{}, err
	}
	keyPath := filepath.Join(s.Dir, "device.key")
	info, err := os.Lstat(keyPath)
	if err != nil {
		return Enrollment{}, fmt.Errorf("stat device key: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return Enrollment{}, errors.New("device key must be a regular file with no group or other permissions")
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return Enrollment{}, fmt.Errorf("read device key: %w", err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return Enrollment{}, errors.New("device key is not valid PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return Enrollment{}, fmt.Errorf("parse device key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return Enrollment{}, errors.New("device key is not ECDSA")
	}
	certPEM, err := os.ReadFile(filepath.Join(s.Dir, "device.crt"))
	if err != nil {
		return Enrollment{}, fmt.Errorf("read device certificate: %w", err)
	}
	caPEM, err := os.ReadFile(filepath.Join(s.Dir, "ca.crt"))
	if err != nil {
		return Enrollment{}, fmt.Errorf("read CA certificate: %w", err)
	}
	deviceIDBytes, err := os.ReadFile(filepath.Join(s.Dir, "device-id"))
	if err != nil {
		return Enrollment{}, fmt.Errorf("read device ID: %w", err)
	}
	deviceID := string(deviceIDBytes)
	for len(deviceID) > 0 && (deviceID[len(deviceID)-1] == '\n' || deviceID[len(deviceID)-1] == '\r') {
		deviceID = deviceID[:len(deviceID)-1]
	}
	if deviceID == "" {
		return Enrollment{}, errors.New("device ID is empty")
	}
	return Enrollment{DeviceID: deviceID, PrivateKey: key, CertPEM: certPEM, CAPEM: caPEM}, nil
}

func (s *Store) LoadCursor() (Cursor, error) {
	raw, err := os.ReadFile(filepath.Join(s.Dir, "cursor.json"))
	if errors.Is(err, os.ErrNotExist) {
		return Cursor{NextSequence: 1}, nil
	}
	if err != nil {
		return Cursor{}, fmt.Errorf("read cursor: %w", err)
	}
	var cursor Cursor
	if err := json.Unmarshal(raw, &cursor); err != nil {
		return Cursor{}, fmt.Errorf("parse cursor: %w", err)
	}
	if cursor.NextSequence == 0 {
		cursor.NextSequence = 1
	}
	return cursor, nil
}

func (s *Store) SaveCursor(cursor Cursor) error {
	if cursor.NextSequence == 0 {
		return errors.New("next sequence must be positive")
	}
	raw, err := json.Marshal(cursor)
	if err != nil {
		return fmt.Errorf("encode cursor: %w", err)
	}
	if err := atomicWrite(filepath.Join(s.Dir, "cursor.json"), append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return nil
}

// LoadInventoryDigests returns the last acknowledged digest for each inventory
// kind. A missing file is the first-run baseline and is not an error.
func (s *Store) LoadInventoryDigests() (map[string]string, error) {
	path := filepath.Join(s.Dir, "inventory-digests.json")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat inventory digests: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > 64<<10 {
		return nil, errors.New("inventory digests must be a small regular file with no group or other permissions")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read inventory digests: %w", err)
	}
	var digests map[string]string
	if err := json.Unmarshal(raw, &digests); err != nil {
		return nil, fmt.Errorf("parse inventory digests: %w", err)
	}
	if digests == nil {
		digests = map[string]string{}
	}
	for kind, digest := range digests {
		if !strings.HasPrefix(kind, "inventory.") || len(digest) != 64 {
			return nil, errors.New("inventory digest state contains an invalid entry")
		}
	}
	return digests, nil
}

func (s *Store) SaveInventoryDigests(digests map[string]string) error {
	if err := s.Ensure(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(digests, "", "  ")
	if err != nil {
		return fmt.Errorf("encode inventory digests: %w", err)
	}
	return atomicWrite(
		filepath.Join(s.Dir, "inventory-digests.json"),
		append(raw, '\n'),
		0o600,
	)
}

func (s *Store) LoadPendingBatch() (*v1.Batch, error) {
	path := filepath.Join(s.Dir, "pending-batch.json")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat pending batch: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("pending batch must be a regular file with no group or other permissions")
	}
	if info.Size() > 1<<20 {
		return nil, errors.New("pending batch exceeds 1 MiB limit")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read pending batch: %w", err)
	}
	var batch v1.Batch
	if err := json.Unmarshal(raw, &batch); err != nil {
		return nil, fmt.Errorf("parse pending batch: %w", err)
	}
	if err := batch.Validate(); err != nil {
		return nil, fmt.Errorf("validate pending batch: %w", err)
	}
	return &batch, nil
}

func (s *Store) SavePendingBatch(batch v1.Batch) error {
	if err := batch.Validate(); err != nil {
		return fmt.Errorf("validate pending batch: %w", err)
	}
	if err := s.Ensure(); err != nil {
		return err
	}
	raw, err := json.Marshal(batch)
	if err != nil {
		return fmt.Errorf("encode pending batch: %w", err)
	}
	if err := atomicWrite(filepath.Join(s.Dir, "pending-batch.json"), append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return nil
}

func (s *Store) ClearPendingBatch() error {
	err := os.Remove(filepath.Join(s.Dir, "pending-batch.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("remove pending batch: %w", err)
	}
	dir, err := os.Open(s.Dir)
	if err != nil {
		return fmt.Errorf("open state directory for sync: %w", err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync state directory: %w", err)
	}
	return nil
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".argus-*")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	tmpName := tmp.Name()
	remove := true
	defer func() {
		if remove {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set temporary file mode: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace %s: %w", filepath.Base(path), err)
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open directory for sync: %w", err)
	}
	if err := dir.Sync(); err != nil {
		_ = dir.Close()
		return fmt.Errorf("sync directory: %w", err)
	}
	if err := dir.Close(); err != nil {
		return fmt.Errorf("close directory: %w", err)
	}
	remove = false
	return nil
}
