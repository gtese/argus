package spool

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

const (
	DefaultMaxBytes = int64(2 << 30)
	DefaultMinAge   = 72 * time.Hour
	MaxEntryBytes   = int64(1 << 20)
	maxEventsEntry  = 64
	magicEntry      = "ARGSP001"
	magicPending    = "ARGSP002"
)

type Priority string

const (
	PriorityHigh Priority = "high"
	PriorityLow  Priority = "low"
)

type Options struct {
	MaxBytes int64
	Now      func() time.Time
	Random   io.Reader
}

type Entry struct {
	ID        string     `json:"id"`
	Priority  Priority   `json:"priority"`
	CreatedAt time.Time  `json:"created_at"`
	Events    []v1.Event `json:"events"`
}

type Pending struct {
	EntryID string   `json:"entry_id"`
	Batch   v1.Batch `json:"batch"`
}

type Stats struct {
	Entries         int       `json:"entries"`
	Bytes           int64     `json:"bytes"`
	DroppedEvents   uint64    `json:"dropped_events"`
	DroppedHigh     uint64    `json:"dropped_high"`
	DroppedLow      uint64    `json:"dropped_low"`
	CorruptEntries  uint64    `json:"corrupt_entries"`
	OldestDroppedAt time.Time `json:"oldest_dropped_at,omitempty"`
	NewestDroppedAt time.Time `json:"newest_dropped_at,omitempty"`
	LastError       string    `json:"last_error,omitempty"`
}

type Store struct {
	dir           string
	entriesDir    string
	quarantineDir string
	pendingDir    string
	key           []byte
	maxBytes      int64
	now           func() time.Time
	random        io.Reader

	mu    sync.Mutex
	stats Stats
}

func Open(stateDir string, options Options) (*Store, error) {
	if options.MaxBytes <= 0 {
		options.MaxBytes = DefaultMaxBytes
	}
	if options.MaxBytes < 1024 {
		return nil, errors.New("spool max bytes must be at least 1024")
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Random == nil {
		options.Random = rand.Reader
	}
	root := filepath.Join(stateDir, "spool")
	store := &Store{
		dir: root, entriesDir: filepath.Join(root, "entries"),
		quarantineDir: filepath.Join(root, "quarantine"),
		pendingDir:    filepath.Join(root, "pending"),
		maxBytes:      options.MaxBytes, now: options.Now, random: options.Random,
	}
	for _, dir := range []string{store.dir, store.entriesDir, store.quarantineDir, store.pendingDir} {
		if err := ensurePrivateDir(dir); err != nil {
			return nil, err
		}
	}
	key, err := loadOrCreateKey(filepath.Join(store.dir, "spool.key"), options.Random)
	if err != nil {
		return nil, err
	}
	store.key = key
	if err := store.recoverStats(); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *Store) Enqueue(priority Priority, events []v1.Event) error {
	if priority != PriorityHigh && priority != PriorityLow {
		return fmt.Errorf("invalid spool priority %q", priority)
	}
	if len(events) == 0 {
		return nil
	}
	for start := 0; start < len(events); start += maxEventsEntry {
		end := start + maxEventsEntry
		if end > len(events) {
			end = len(events)
		}
		chunk := append([]v1.Event(nil), events[start:end]...)
		if _, err := s.enqueueOne(priority, chunk); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) enqueueOne(priority Priority, events []v1.Event) (string, error) {
	id, err := randomHex(s.random, 12)
	if err != nil {
		return "", err
	}
	now := s.now().UTC()
	entry := Entry{ID: id, Priority: priority, CreatedAt: now, Events: events}
	raw, err := json.Marshal(entry)
	if err != nil {
		return "", fmt.Errorf("encode spool entry: %w", err)
	}
	if int64(len(raw)) > MaxEntryBytes {
		return "", fmt.Errorf("spool entry exceeds %d bytes", MaxEntryBytes)
	}
	sealed, err := seal(s.key, []byte(magicEntry), entryAAD(priority, id, now), raw)
	if err != nil {
		return "", err
	}
	name := fmt.Sprintf("%s-%d-%s.sp1", priority, now.UnixNano(), id)
	path := filepath.Join(s.entriesDir, name)
	if err := atomicWrite(path, sealed, 0o600); err != nil {
		return "", fmt.Errorf("persist spool entry: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enforceCapacityLocked(); err != nil {
		return "", err
	}
	return id, nil
}

// AdoptLegacyPending moves an old plaintext pending-batch.json into the
// encrypted spool without changing its already-signed batch bytes.
func (s *Store) AdoptLegacyPending(batch v1.Batch) error {
	if err := batch.Validate(); err != nil {
		return fmt.Errorf("validate legacy pending batch: %w", err)
	}
	id, err := s.enqueueOne(PriorityHigh, batch.Events)
	if err != nil {
		return err
	}
	if err := s.SavePending(Pending{EntryID: id, Batch: batch}); err != nil {
		_ = s.Ack(id)
		return err
	}
	return nil
}

func (s *Store) HasEntries() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	names, err := s.entryNamesLocked()
	return err == nil && len(names) > 0
}

func (s *Store) Peek() (*Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	names, err := s.entryNamesLocked()
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		entry, loadErr := s.loadEntryLocked(name)
		if loadErr != nil {
			s.quarantineLocked(name, loadErr)
			continue
		}
		return entry, nil
	}
	return nil, nil
}

func (s *Store) Ack(id string) error {
	if !isHexID(id) {
		return errors.New("invalid spool entry id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	names, err := s.entryNamesLocked()
	if err != nil {
		return err
	}
	for _, name := range names {
		if strings.HasSuffix(name, "-"+id+".sp1") {
			if err := os.Remove(filepath.Join(s.entriesDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("ack spool entry: %w", err)
			}
			return syncDir(s.entriesDir)
		}
	}
	return nil
}

func (s *Store) SavePending(pending Pending) error {
	if !isHexID(pending.EntryID) {
		return errors.New("pending batch has invalid spool entry id")
	}
	if err := pending.Batch.Validate(); err != nil {
		return fmt.Errorf("validate pending batch: %w", err)
	}
	raw, err := json.Marshal(pending)
	if err != nil {
		return fmt.Errorf("encode pending batch: %w", err)
	}
	sealed, err := seal(s.key, []byte(magicPending), []byte("pending"), raw)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(s.pendingDir, "pending.sp1"), sealed, 0o600)
}

func (s *Store) LoadPending() (*Pending, error) {
	path := filepath.Join(s.pendingDir, "pending.sp1")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat pending batch: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > MaxEntryBytes+64 {
		return nil, s.quarantinePending(path, errors.New("pending batch file is unsafe or too large"))
	}
	sealed, err := os.ReadFile(path)
	if err != nil {
		return nil, s.quarantinePending(path, fmt.Errorf("read pending batch: %w", err))
	}
	raw, err := open(s.key, []byte(magicPending), []byte("pending"), sealed)
	if err != nil {
		return nil, s.quarantinePending(path, fmt.Errorf("decrypt pending batch: %w", err))
	}
	defer zero(raw)
	var pending Pending
	if err := json.Unmarshal(raw, &pending); err != nil {
		return nil, s.quarantinePending(path, fmt.Errorf("decode pending batch: %w", err))
	}
	if err := pending.Batch.Validate(); err != nil {
		return nil, s.quarantinePending(path, fmt.Errorf("validate pending batch: %w", err))
	}
	return &pending, nil
}

func (s *Store) ClearPending() error {
	err := os.Remove(filepath.Join(s.pendingDir, "pending.sp1"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("remove pending batch: %w", err)
	}
	return syncDir(s.pendingDir)
}

func (s *Store) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	stats := s.stats
	entries, total, err := s.measureLocked()
	if err == nil {
		stats.Entries, stats.Bytes = entries, total
	}
	return stats
}

func (s *Store) Capacity() int64 { return s.maxBytes }

func (s *Store) enforceCapacityLocked() error {
	entries, total, err := s.measureLocked()
	if err != nil {
		return err
	}
	s.stats.Entries, s.stats.Bytes = entries, total
	for total > s.maxBytes {
		names, err := s.entryNamesLocked()
		if err != nil || len(names) == 0 {
			return err
		}
		victim := ""
		for _, name := range names {
			if strings.HasPrefix(name, string(PriorityLow)+"-") {
				victim = name
				break
			}
		}
		if victim == "" {
			victim = names[0]
		}
		entry, loadErr := s.loadEntryLocked(victim)
		if loadErr != nil {
			s.quarantineLocked(victim, loadErr)
			continue
		}
		info, err := os.Lstat(filepath.Join(s.entriesDir, victim))
		if err != nil {
			continue
		}
		if err := os.Remove(filepath.Join(s.entriesDir, victim)); err != nil {
			return fmt.Errorf("evict spool entry: %w", err)
		}
		total -= info.Size()
		s.stats.Entries--
		s.recordDroppedLocked(entry)
	}
	s.stats.Bytes = total
	return syncDir(s.entriesDir)
}

func (s *Store) recordDroppedLocked(entry *Entry) {
	count := uint64(len(entry.Events))
	s.stats.DroppedEvents += count
	if entry.Priority == PriorityHigh {
		s.stats.DroppedHigh += count
	} else {
		s.stats.DroppedLow += count
	}
	for _, event := range entry.Events {
		at := event.CollectedAt.UTC()
		if at.IsZero() {
			continue
		}
		if s.stats.OldestDroppedAt.IsZero() || at.Before(s.stats.OldestDroppedAt) {
			s.stats.OldestDroppedAt = at
		}
		if s.stats.NewestDroppedAt.IsZero() || at.After(s.stats.NewestDroppedAt) {
			s.stats.NewestDroppedAt = at
		}
	}
}

func (s *Store) recoverStats() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _, err := s.measureLocked()
	return err
}

func (s *Store) measureLocked() (int, int64, error) {
	names, err := s.entryNamesLocked()
	if err != nil {
		return 0, 0, err
	}
	var total int64
	valid := 0
	for _, name := range names {
		info, err := os.Lstat(filepath.Join(s.entriesDir, name))
		if err != nil {
			continue
		}
		if !info.Mode().IsRegular() || info.Size() > MaxEntryBytes+128 {
			s.quarantineLocked(name, errors.New("invalid spool entry file type or size"))
			continue
		}
		total += info.Size()
		valid++
	}
	return valid, total, nil
}

func (s *Store) entryNamesLocked() ([]string, error) {
	items, err := os.ReadDir(s.entriesDir)
	if err != nil {
		return nil, fmt.Errorf("list spool entries: %w", err)
	}
	type item struct {
		name string
		at   int64
	}
	names := make([]item, 0, len(items))
	for _, entry := range items {
		name := entry.Name()
		if !strings.HasSuffix(name, ".sp1") || strings.HasPrefix(name, ".") {
			continue
		}
		priority, at, id, ok := parseEntryName(name)
		if !ok {
			s.quarantineLocked(name, errors.New("invalid spool filename"))
			continue
		}
		_ = priority
		_ = id
		names = append(names, item{name: name, at: at})
	}
	sort.Slice(names, func(i, j int) bool {
		if names[i].at != names[j].at {
			return names[i].at < names[j].at
		}
		return names[i].name < names[j].name
	})
	out := make([]string, len(names))
	for i := range names {
		out[i] = names[i].name
	}
	return out, nil
}

func (s *Store) loadEntryLocked(name string) (*Entry, error) {
	priority, at, id, ok := parseEntryName(name)
	if !ok {
		return nil, errors.New("invalid spool entry name")
	}
	path := filepath.Join(s.entriesDir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > MaxEntryBytes+64 {
		return nil, errors.New("spool entry is not a bounded regular file")
	}
	sealed, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := open(s.key, []byte(magicEntry), entryAAD(priority, id, time.Unix(0, at).UTC()), sealed)
	if err != nil {
		return nil, err
	}
	defer zero(raw)
	var entry Entry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return nil, err
	}
	if entry.ID != id || entry.Priority != priority || entry.CreatedAt.UnixNano() != at || len(entry.Events) == 0 || len(entry.Events) > maxEventsEntry {
		return nil, errors.New("spool entry metadata mismatch")
	}
	return &entry, nil
}

func (s *Store) quarantineLocked(name string, cause error) {
	source := filepath.Join(s.entriesDir, name)
	target := filepath.Join(s.quarantineDir, name+".corrupt")
	if err := os.Rename(source, target); err == nil {
		_ = syncDir(s.quarantineDir)
		_ = syncDir(s.entriesDir)
		s.stats.CorruptEntries++
		s.stats.LastError = cause.Error()
	}
}

func (s *Store) quarantinePending(path string, cause error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	target := filepath.Join(s.quarantineDir, fmt.Sprintf("pending-%d.corrupt", s.now().UTC().UnixNano()))
	if err := os.Rename(path, target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("quarantine corrupt pending batch: %w", err)
	}
	_ = syncDir(s.quarantineDir)
	_ = syncDir(s.pendingDir)
	s.stats.CorruptEntries++
	s.stats.LastError = cause.Error()
	return fmt.Errorf("corrupt pending batch quarantined: %w", cause)
}

func parseEntryName(name string) (Priority, int64, string, bool) {
	base := strings.TrimSuffix(name, ".sp1")
	parts := strings.Split(base, "-")
	if len(parts) != 3 {
		return "", 0, "", false
	}
	priority := Priority(parts[0])
	if priority != PriorityHigh && priority != PriorityLow {
		return "", 0, "", false
	}
	at, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || !isHexID(parts[2]) {
		return "", 0, "", false
	}
	return priority, at, parts[2], true
}

func entryAAD(priority Priority, id string, at time.Time) []byte {
	return []byte(magicEntry + "|" + string(priority) + "|" + id + "|" + strconv.FormatInt(at.UnixNano(), 10))
}

func seal(key, magic, aad, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(magic)+len(nonce)+len(plaintext)+gcm.Overhead())
	out = append(out, magic...)
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, plaintext, aad)
	return out, nil
}

func open(key, magic, aad, sealed []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < len(magic)+gcm.NonceSize()+gcm.Overhead() || string(sealed[:len(magic)]) != string(magic) {
		return nil, errors.New("encrypted spool file has invalid header")
	}
	nonce := sealed[len(magic) : len(magic)+gcm.NonceSize()]
	return gcm.Open(nil, nonce, sealed[len(magic)+gcm.NonceSize():], aad)
}

func loadOrCreateKey(path string, random io.Reader) ([]byte, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		key := make([]byte, 32)
		if _, err := io.ReadFull(random, key); err != nil {
			return nil, fmt.Errorf("generate spool key: %w", err)
		}
		if err := atomicWrite(path, key, 0o600); err != nil {
			zero(key)
			return nil, fmt.Errorf("save spool key: %w", err)
		}
		return key, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat spool key: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() != 32 {
		return nil, errors.New("spool key must be a 32-byte regular file with mode 0600 or stricter")
	}
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read spool key: %w", err)
	}
	return key, nil
}

func ensurePrivateDir(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(path, 0o700); err != nil {
			return fmt.Errorf("create spool directory: %w", err)
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return fmt.Errorf("stat spool directory: %w", err)
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("spool path %s must be a private directory", path)
	}
	return nil
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".argus-spool-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	remove := true
	defer func() {
		if remove {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return err
	}
	remove = false
	return nil
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func randomHex(random io.Reader, bytes int) (string, error) {
	buf := make([]byte, bytes)
	if _, err := io.ReadFull(random, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func isHexID(value string) bool {
	if len(value) != 24 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func zero(data []byte) {
	for i := range data {
		data[i] = 0
	}
}
