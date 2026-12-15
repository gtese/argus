package spool

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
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
	magicStats      = "ARGSP003"
	quarantineAge   = 7 * 24 * time.Hour
	maxQuarantine   = int64(64 << 20)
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

	pendingEntryID string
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
	if err := store.cleanupIncompleteLocked(); err != nil {
		return nil, err
	}
	if err := store.pruneQuarantineLocked(); err != nil {
		return nil, err
	}
	_, _ = store.loadPendingLocked()
	if err := store.enforceCapacityLocked(); err != nil {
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
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enqueueWithIDLocked(priority, id, events, s.now().UTC()); err != nil {
		return "", err
	}
	return id, nil
}

func (s *Store) enqueueWithIDLocked(priority Priority, id string, events []v1.Event, now time.Time) error {
	if !isHexID(id) {
		return errors.New("invalid spool entry id")
	}
	if existing, err := s.findEntryNameByIDLocked(id); err != nil {
		return err
	} else if existing != "" {
		return nil
	}
	entry := Entry{ID: id, Priority: priority, CreatedAt: now, Events: events}
	raw, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("encode spool entry: %w", err)
	}
	if int64(len(raw)) > MaxEntryBytes {
		return fmt.Errorf("spool entry exceeds %d bytes", MaxEntryBytes)
	}
	sealed, err := seal(s.key, []byte(magicEntry), entryAAD(priority, id, now), raw, s.random)
	if err != nil {
		return err
	}
	name := fmt.Sprintf("%s-%d-%s.sp1", priority, now.UnixNano(), id)
	path := filepath.Join(s.entriesDir, name)
	if err := atomicWrite(path, sealed, 0o600); err != nil {
		return fmt.Errorf("persist spool entry: %w", err)
	}
	if err := s.enforceCapacityLocked(); err != nil {
		return err
	}
	return nil
}

// AdoptLegacyPending moves an old plaintext pending-batch.json into the
// encrypted spool without changing its already-signed batch bytes.
func (s *Store) AdoptLegacyPending(batch v1.Batch) error {
	if err := batch.Validate(); err != nil {
		return fmt.Errorf("validate legacy pending batch: %w", err)
	}
	id := legacyEntryID(batch)
	s.mu.Lock()
	defer s.mu.Unlock()
	pending, err := s.loadPendingLocked()
	if err != nil {
		return err
	}
	if pending != nil {
		if sameBatch(pending.Batch, batch) {
			return nil
		}
		return errors.New("different encrypted pending batch already exists")
	}
	now := s.now().UTC()
	if len(batch.Events) > 0 && !batch.Events[0].CollectedAt.IsZero() {
		now = batch.Events[0].CollectedAt.UTC()
	}
	s.pendingEntryID = id
	if err := s.enqueueWithIDLocked(PriorityHigh, id, batch.Events, now); err != nil {
		s.pendingEntryID = ""
		return err
	}
	return s.savePendingLocked(Pending{EntryID: id, Batch: batch})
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
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.savePendingLocked(pending)
}

func (s *Store) savePendingLocked(pending Pending) error {
	raw, err := json.Marshal(pending)
	if err != nil {
		return fmt.Errorf("encode pending batch: %w", err)
	}
	sealed, err := seal(s.key, []byte(magicPending), []byte("pending"), raw, s.random)
	if err != nil {
		return err
	}
	if err := atomicWrite(filepath.Join(s.pendingDir, "pending.sp1"), sealed, 0o600); err != nil {
		return err
	}
	s.pendingEntryID = pending.EntryID
	return s.enforceCapacityLocked()
}

func (s *Store) LoadPending() (*Pending, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadPendingLocked()
}

func (s *Store) loadPendingLocked() (*Pending, error) {
	path := filepath.Join(s.pendingDir, "pending.sp1")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat pending batch: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > MaxEntryBytes+64 {
		return nil, s.quarantinePendingLocked(path, errors.New("pending batch file is unsafe or too large"))
	}
	sealed, err := os.ReadFile(path)
	if err != nil {
		return nil, s.quarantinePendingLocked(path, fmt.Errorf("read pending batch: %w", err))
	}
	raw, err := open(s.key, []byte(magicPending), []byte("pending"), sealed)
	if err != nil {
		return nil, s.quarantinePendingLocked(path, fmt.Errorf("decrypt pending batch: %w", err))
	}
	defer zero(raw)
	var pending Pending
	if err := json.Unmarshal(raw, &pending); err != nil {
		return nil, s.quarantinePendingLocked(path, fmt.Errorf("decode pending batch: %w", err))
	}
	if err := pending.Batch.Validate(); err != nil {
		return nil, s.quarantinePendingLocked(path, fmt.Errorf("validate pending batch: %w", err))
	}
	s.pendingEntryID = pending.EntryID
	return &pending, nil
}

func (s *Store) ClearPending() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := os.Remove(filepath.Join(s.pendingDir, "pending.sp1"))
	if errors.Is(err, os.ErrNotExist) {
		s.pendingEntryID = ""
		return nil
	}
	if err != nil {
		return fmt.Errorf("remove pending batch: %w", err)
	}
	s.pendingEntryID = ""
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
	if err := s.pruneQuarantineLocked(); err != nil {
		return err
	}
	entries, total, err := s.measureLocked()
	if err != nil {
		return err
	}
	s.stats.Entries, s.stats.Bytes = entries, total
	for total > s.maxBytes {
		if removed, size, err := s.trimOldestQuarantineLocked(); err != nil {
			return err
		} else if removed {
			total -= size
			continue
		}
		names, err := s.entryNamesLocked()
		if err != nil {
			return err
		}
		victim := ""
		for _, name := range names {
			if strings.HasSuffix(name, "-"+s.pendingEntryID+".sp1") && s.pendingEntryID != "" {
				continue
			}
			if strings.HasPrefix(name, string(PriorityLow)+"-") {
				victim = name
				break
			}
		}
		if victim == "" {
			for _, name := range names {
				if strings.HasSuffix(name, "-"+s.pendingEntryID+".sp1") && s.pendingEntryID != "" {
					continue
				}
				victim = name
				break
			}
		}
		if victim == "" {
			return errors.New("spool capacity is occupied by a protected pending batch")
		}
		entry, loadErr := s.loadEntryLocked(victim)
		if loadErr != nil {
			s.quarantineLocked(victim, loadErr)
			entries, total, err = s.measureLocked()
			if err != nil {
				return err
			}
			s.stats.Entries, s.stats.Bytes = entries, total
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
		if err := s.recordDroppedLocked(entry); err != nil {
			return err
		}
	}
	s.stats.Bytes = total
	return syncDir(s.entriesDir)
}

func (s *Store) recordDroppedLocked(entry *Entry) error {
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
	return s.persistStatsLocked()
}

func (s *Store) recoverStats() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadStatsLocked(); err != nil {
		source := filepath.Join(s.dir, "stats.sp1")
		target := filepath.Join(s.quarantineDir, fmt.Sprintf("stats-%d.corrupt", s.now().UTC().UnixNano()))
		if renameErr := os.Rename(source, target); renameErr != nil && !errors.Is(renameErr, os.ErrNotExist) {
			return fmt.Errorf("quarantine corrupt spool stats: %w", renameErr)
		}
		_ = syncDir(s.quarantineDir)
		_ = syncDir(s.dir)
		s.stats = Stats{CorruptEntries: 1, LastError: err.Error()}
		if persistErr := s.persistStatsLocked(); persistErr != nil {
			return persistErr
		}
	}
	entries, total, err := s.measureLocked()
	if err != nil {
		return err
	}
	s.stats.Entries, s.stats.Bytes = entries, total
	return nil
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
	for _, item := range mustDirEntries(s.quarantineDir) {
		if info, statErr := os.Lstat(filepath.Join(s.quarantineDir, item.Name())); statErr == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
	}
	for _, item := range mustDirEntries(s.pendingDir) {
		if info, statErr := os.Lstat(filepath.Join(s.pendingDir, item.Name())); statErr == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
	}
	for _, item := range mustDirEntries(s.entriesDir) {
		if !strings.HasPrefix(item.Name(), ".argus-spool-") {
			continue
		}
		if info, statErr := os.Lstat(filepath.Join(s.entriesDir, item.Name())); statErr == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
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
		_ = s.persistStatsLocked()
		_ = s.pruneQuarantineLocked()
	}
}

func (s *Store) quarantinePendingLocked(path string, cause error) error {
	target := filepath.Join(s.quarantineDir, fmt.Sprintf("pending-%d.corrupt", s.now().UTC().UnixNano()))
	if err := os.Rename(path, target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("quarantine corrupt pending batch: %w", err)
	}
	_ = syncDir(s.quarantineDir)
	_ = syncDir(s.pendingDir)
	s.stats.CorruptEntries++
	s.stats.LastError = cause.Error()
	s.pendingEntryID = ""
	_ = s.persistStatsLocked()
	_ = s.pruneQuarantineLocked()
	return fmt.Errorf("corrupt pending batch quarantined: %w", cause)
}

type persistedStats struct {
	DroppedEvents   uint64    `json:"dropped_events"`
	DroppedHigh     uint64    `json:"dropped_high"`
	DroppedLow      uint64    `json:"dropped_low"`
	CorruptEntries  uint64    `json:"corrupt_entries"`
	OldestDroppedAt time.Time `json:"oldest_dropped_at,omitempty"`
	NewestDroppedAt time.Time `json:"newest_dropped_at,omitempty"`
	LastError       string    `json:"last_error,omitempty"`
}

func (s *Store) loadStatsLocked() error {
	path := filepath.Join(s.dir, "stats.sp1")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat spool stats: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() <= 0 || info.Size() > 64<<10 {
		return errors.New("spool stats file is unsafe or too large")
	}
	sealed, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read spool stats: %w", err)
	}
	raw, err := open(s.key, []byte(magicStats), []byte("stats"), sealed)
	if err != nil {
		return fmt.Errorf("decrypt spool stats: %w", err)
	}
	defer zero(raw)
	var persisted persistedStats
	if err := json.Unmarshal(raw, &persisted); err != nil {
		return fmt.Errorf("decode spool stats: %w", err)
	}
	s.stats.DroppedEvents = persisted.DroppedEvents
	s.stats.DroppedHigh = persisted.DroppedHigh
	s.stats.DroppedLow = persisted.DroppedLow
	s.stats.CorruptEntries = persisted.CorruptEntries
	s.stats.OldestDroppedAt = persisted.OldestDroppedAt
	s.stats.NewestDroppedAt = persisted.NewestDroppedAt
	s.stats.LastError = persisted.LastError
	return nil
}

func (s *Store) persistStatsLocked() error {
	persisted := persistedStats{
		DroppedEvents: s.stats.DroppedEvents, DroppedHigh: s.stats.DroppedHigh,
		DroppedLow: s.stats.DroppedLow, CorruptEntries: s.stats.CorruptEntries,
		OldestDroppedAt: s.stats.OldestDroppedAt, NewestDroppedAt: s.stats.NewestDroppedAt,
		LastError: s.stats.LastError,
	}
	raw, err := json.Marshal(persisted)
	if err != nil {
		return fmt.Errorf("encode spool stats: %w", err)
	}
	sealed, err := seal(s.key, []byte(magicStats), []byte("stats"), raw, s.random)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(s.dir, "stats.sp1"), sealed, 0o600)
}

func (s *Store) cleanupIncompleteLocked() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, dir := range []string{s.dir, s.entriesDir, s.quarantineDir, s.pendingDir} {
		items, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, item := range items {
			if strings.HasPrefix(item.Name(), ".argus-spool-") {
				if err := os.Remove(filepath.Join(dir, item.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
			}
		}
	}
	return nil
}

func maxQuarantineBytes(maxBytes int64) int64 {
	limit := maxBytes / 10
	if limit > maxQuarantine {
		limit = maxQuarantine
	}
	if limit < 1024 {
		limit = 1024
	}
	return limit
}

func (s *Store) pruneQuarantineLocked() error {
	items, err := os.ReadDir(s.quarantineDir)
	if err != nil {
		return err
	}
	type fileItem struct {
		path  string
		at    time.Time
		bytes int64
	}
	files := make([]fileItem, 0, len(items))
	var total int64
	now := s.now().UTC()
	limit := maxQuarantineBytes(s.maxBytes)
	for _, item := range items {
		path := filepath.Join(s.quarantineDir, item.Name())
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if now.Sub(info.ModTime()) > quarantineAge {
			_ = os.Remove(path)
			continue
		}
		files = append(files, fileItem{path: path, at: info.ModTime(), bytes: info.Size()})
		total += info.Size()
	}
	sort.Slice(files, func(i, j int) bool { return files[i].at.Before(files[j].at) })
	removed := false
	for total > limit && len(files) > 0 {
		_ = os.Remove(files[0].path)
		total -= files[0].bytes
		files = files[1:]
		removed = true
	}
	if removed {
		return syncDir(s.quarantineDir)
	}
	return nil
}

func (s *Store) trimOldestQuarantineLocked() (bool, int64, error) {
	items, err := os.ReadDir(s.quarantineDir)
	if err != nil {
		return false, 0, err
	}
	type fileItem struct {
		path  string
		at    time.Time
		bytes int64
	}
	var oldest *fileItem
	for _, item := range items {
		path := filepath.Join(s.quarantineDir, item.Name())
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		candidate := fileItem{path: path, at: info.ModTime(), bytes: info.Size()}
		if oldest == nil || candidate.at.Before(oldest.at) {
			oldest = &candidate
		}
	}
	if oldest == nil {
		return false, 0, nil
	}
	if err := os.Remove(oldest.path); err != nil {
		return false, 0, err
	}
	if err := syncDir(s.quarantineDir); err != nil {
		return false, 0, err
	}
	return true, oldest.bytes, nil
}

func mustDirEntries(path string) []os.DirEntry {
	items, _ := os.ReadDir(path)
	return items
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

func legacyEntryID(batch v1.Batch) string {
	sum := sha256.Sum256([]byte(
		"argus-legacy-pending-v1\x00" + batch.DeviceID + "\x00" +
			batch.BatchID + "\x00" + batch.BatchHash + "\x00" + batch.Signature,
	))
	return hex.EncodeToString(sum[:12])
}

func sameBatch(left, right v1.Batch) bool {
	a, err := v1.CanonicalJSON(left)
	if err != nil {
		return false
	}
	b, err := v1.CanonicalJSON(right)
	if err != nil {
		return false
	}
	return bytes.Equal(a, b)
}

func (s *Store) findEntryNameByIDLocked(id string) (string, error) {
	names, err := s.entryNamesLocked()
	if err != nil {
		return "", err
	}
	for _, name := range names {
		if strings.HasSuffix(name, "-"+id+".sp1") {
			return name, nil
		}
	}
	return "", nil
}

func entryAAD(priority Priority, id string, at time.Time) []byte {
	return []byte(magicEntry + "|" + string(priority) + "|" + id + "|" + strconv.FormatInt(at.UnixNano(), 10))
}

func seal(key, magic, aad, plaintext []byte, random io.Reader) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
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
