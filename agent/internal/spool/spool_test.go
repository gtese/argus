package spool

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func testEvent(id, detail string, at time.Time) v1.Event {
	return v1.Event{
		ID: id, SchemaVersion: v1.SchemaVersion, DeviceID: "device-1",
		Sequence: 1, CollectedAt: at, ClockTrust: v1.ClockTrustReliable,
		Kind: v1.EventKindClientHeartbeat, Host: v1.Host{Hostname: "host", IP: "172.16.50.10"},
		Attributes: map[string]string{"detail": detail},
	}
}

func fixedRandom() *bytes.Reader {
	raw := make([]byte, 4096)
	for i := range raw {
		raw[i] = byte(i%251 + 1)
	}
	return bytes.NewReader(raw)
}

func TestDefaultSpoolLimitIsOneGiB(t *testing.T) {
	if DefaultMaxBytes != int64(1<<30) {
		t.Fatalf("DefaultMaxBytes = %d, want 1 GiB", DefaultMaxBytes)
	}
}

func TestSpoolEncryptsEventsAtRest(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	store, err := Open(dir, Options{Now: func() time.Time { return now }, Random: fixedRandom()})
	if err != nil {
		t.Fatal(err)
	}
	const clearMarker = "CLEAR-TEXT-EVENT-MARKER"
	event := testEvent("event-1", clearMarker, now)
	if err := store.Enqueue(PriorityHigh, []v1.Event{event}); err != nil {
		t.Fatal(err)
	}
	err = filepath.Walk(dir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil || info.IsDir() {
			return walkErr
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if bytes.Contains(raw, []byte(clearMarker)) {
			t.Fatalf("plaintext marker found in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	entry, err := store.Peek()
	if err != nil || entry == nil {
		t.Fatalf("Peek() = %#v, %v", entry, err)
	}
	if got := entry.Events[0].Attributes["detail"]; got != clearMarker {
		t.Fatalf("detail = %q", got)
	}
}

func TestSpoolEvictsOldestLowPriorityBeforeHigh(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	tick := 0
	store, err := Open(dir, Options{
		MaxBytes: 2600,
		Now: func() time.Time {
			tick++
			return base.Add(time.Duration(tick) * time.Second)
		},
		Random: fixedRandom(),
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := store.Enqueue(PriorityLow, []v1.Event{testEvent("low-"+string(rune('a'+i)), strings.Repeat("low", 40), base)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Enqueue(PriorityHigh, []v1.Event{testEvent("high-a", strings.Repeat("high", 40), base.Add(time.Minute))}); err != nil {
		t.Fatal(err)
	}
	if err := store.Enqueue(PriorityLow, []v1.Event{testEvent("low-new", strings.Repeat("low", 40), base.Add(2*time.Minute))}); err != nil {
		t.Fatal(err)
	}
	stats := store.Stats()
	if stats.DroppedLow == 0 || stats.DroppedHigh != 0 {
		t.Fatalf("unexpected eviction stats: %+v", stats)
	}
	foundHigh := false
	for {
		entry, err := store.Peek()
		if err != nil {
			t.Fatal(err)
		}
		if entry == nil {
			break
		}
		if entry.Events[0].ID == "high-a" {
			foundHigh = true
		}
		if err := store.Ack(entry.ID); err != nil {
			t.Fatal(err)
		}
	}
	if !foundHigh {
		t.Fatal("high-priority entry was evicted before low-priority entries")
	}
}

func TestPendingIsEncryptedAndRecoverable(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	store, err := Open(dir, Options{Now: func() time.Time { return now }, Random: fixedRandom()})
	if err != nil {
		t.Fatal(err)
	}
	entryID, err := store.enqueueOne(PriorityHigh, []v1.Event{testEvent("event-pending", "PENDING-CLEAR-MARKER", now)})
	if err != nil {
		t.Fatal(err)
	}
	batch := v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "batch-1", DeviceID: "device-1",
		BatchHash: strings.Repeat("a", 64), Signature: "sig",
		Events: []v1.Event{testEvent("event-pending", "PENDING-CLEAR-MARKER", now)},
	}
	if err := store.SavePending(Pending{EntryID: entryID, Batch: batch}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "spool", "pending", "pending.sp1"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("PENDING-CLEAR-MARKER")) {
		t.Fatal("pending batch contains plaintext")
	}
	reopened, err := Open(dir, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := reopened.LoadPending()
	if err != nil || pending == nil || pending.EntryID != entryID {
		t.Fatalf("LoadPending() = %#v, %v", pending, err)
	}
	if err := reopened.ClearPending(); err != nil {
		t.Fatal(err)
	}
}

func TestCorruptEntryIsQuarantined(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	store, err := Open(dir, Options{Now: func() time.Time { return now }, Random: fixedRandom()})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Enqueue(PriorityHigh, []v1.Event{testEvent("event-corrupt", "secret", now)}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "spool", "entries"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries = %v, %v", entries, err)
	}
	path := filepath.Join(dir, "spool", "entries", entries[0].Name())
	if err := os.WriteFile(path, []byte("corrupted"), 0600); err != nil {
		t.Fatal(err)
	}
	entry, err := store.Peek()
	if err != nil || entry != nil {
		t.Fatalf("Peek() = %#v, %v", entry, err)
	}
	if got := store.Stats().CorruptEntries; got != 1 {
		t.Fatalf("CorruptEntries = %d", got)
	}
	quarantined, err := os.ReadDir(filepath.Join(dir, "spool", "quarantine"))
	if err != nil || len(quarantined) != 1 {
		t.Fatalf("quarantine = %v, %v", quarantined, err)
	}
}

func TestCorruptPendingIsQuarantinedWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	store, err := Open(dir, Options{Now: func() time.Time { return now }, Random: fixedRandom()})
	if err != nil {
		t.Fatal(err)
	}
	pendingPath := filepath.Join(dir, "spool", "pending", "pending.sp1")
	if err := os.WriteFile(pendingPath, []byte("corrupt-pending"), 0600); err != nil {
		t.Fatal(err)
	}
	if pending, err := store.LoadPending(); err == nil || pending != nil || !strings.Contains(err.Error(), "quarantined") {
		t.Fatalf("LoadPending() = %#v, %v", pending, err)
	}
	if _, err := os.Stat(pendingPath); !os.IsNotExist(err) {
		t.Fatalf("corrupt pending file still exists: %v", err)
	}
	if pending, err := store.LoadPending(); err != nil || pending != nil {
		t.Fatalf("second LoadPending() = %#v, %v", pending, err)
	}
	if got := store.Stats().CorruptEntries; got != 1 {
		t.Fatalf("CorruptEntries = %d", got)
	}
}

func TestSpoolRetainsEntryForAtLeast72Hours(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	now := base
	store, err := Open(dir, Options{Now: func() time.Time { return now }, Random: fixedRandom()})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Enqueue(PriorityHigh, []v1.Event{testEvent("event-old", "keep", base)}); err != nil {
		t.Fatal(err)
	}
	now = base.Add(72 * time.Hour)
	reopened, err := Open(dir, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	entry, err := reopened.Peek()
	if err != nil || entry == nil || entry.Events[0].ID != "event-old" {
		t.Fatalf("entry not retained at 72h: %#v, %v", entry, err)
	}
}

func TestEntryIDIsBoundedHex(t *testing.T) {
	if !isHexID(hex.EncodeToString(make([]byte, 12))) {
		t.Fatal("valid hex id rejected")
	}
	if isHexID("../../etc/passwd") {
		t.Fatal("unsafe id accepted")
	}
}

func TestLegacyAdoptionIsIdempotentAfterCrashBetweenEntryAndPending(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	store, err := Open(dir, Options{
		Now:    func() time.Time { return now },
		Random: fixedRandom(),
	})
	if err != nil {
		t.Fatal(err)
	}
	batch := v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "legacy-batch", DeviceID: "device-1",
		BatchHash: strings.Repeat("b", 64), Signature: "legacy-signature",
		Events: []v1.Event{testEvent("legacy-event", "legacy", now)},
	}
	id := legacyEntryID(batch)
	store.mu.Lock()
	if err := store.enqueueWithIDLocked(PriorityHigh, id, batch.Events, now); err != nil {
		store.mu.Unlock()
		t.Fatal(err)
	}
	store.pendingEntryID = ""
	store.mu.Unlock()

	if err := store.AdoptLegacyPending(batch); err != nil {
		t.Fatal(err)
	}
	if err := store.AdoptLegacyPending(batch); err != nil {
		t.Fatalf("second adoption = %v", err)
	}
	if got := store.Stats().Entries; got != 1 {
		t.Fatalf("entries after retry = %d, want 1", got)
	}
	pending, err := store.LoadPending()
	if err != nil || pending == nil || pending.EntryID != id || !sameBatch(pending.Batch, batch) {
		t.Fatalf("pending = %#v, %v", pending, err)
	}
}

func TestDropAndCorruptionStatsSurviveReopen(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	store, err := Open(dir, Options{
		MaxBytes: 1500,
		Now:      func() time.Time { return now },
		Random:   fixedRandom(),
	})
	if err != nil {
		t.Fatal(err)
	}
	base := testEvent("low-old", strings.Repeat("old", 250), now.Add(-time.Hour))
	recent := testEvent("low-new", strings.Repeat("new", 250), now)
	if err := store.Enqueue(PriorityLow, []v1.Event{base}); err != nil {
		t.Fatal(err)
	}
	if err := store.Enqueue(PriorityLow, []v1.Event{recent}); err != nil {
		t.Fatal(err)
	}
	first := store.Stats()
	if first.DroppedEvents == 0 || first.OldestDroppedAt.IsZero() {
		t.Fatalf("expected drop stats, got %+v", first)
	}
	// Corrupt one remaining entry and quarantine it.
	entries, err := os.ReadDir(filepath.Join(dir, "spool", "entries"))
	if err != nil || len(entries) == 0 {
		t.Fatalf("entries = %v, %v", entries, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "spool", "entries", entries[0].Name()), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if entry, err := store.Peek(); err != nil || entry != nil {
		t.Fatalf("Peek corrupt = %#v, %v", entry, err)
	}
	before := store.Stats()
	if before.CorruptEntries == 0 || before.DroppedEvents != first.DroppedEvents {
		t.Fatalf("stats before reopen = %+v", before)
	}
	reopened, err := Open(dir, Options{
		MaxBytes: 1500,
		Now:      func() time.Time { return now },
		Random:   fixedRandom(),
	})
	if err != nil {
		t.Fatal(err)
	}
	after := reopened.Stats()
	if after.DroppedEvents != before.DroppedEvents || after.DroppedHigh != before.DroppedHigh ||
		after.DroppedLow != before.DroppedLow || after.CorruptEntries != before.CorruptEntries ||
		!after.OldestDroppedAt.Equal(before.OldestDroppedAt) || !after.NewestDroppedAt.Equal(before.NewestDroppedAt) {
		t.Fatalf("stats lost after reopen: before=%+v after=%+v", before, after)
	}
}

func TestPendingEntryIsProtectedFromEvictionAndPendingBytesCounted(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	store, err := Open(dir, Options{
		MaxBytes: 1 << 20,
		Now:      func() time.Time { return now },
		Random:   fixedRandom(),
	})
	if err != nil {
		t.Fatal(err)
	}
	protected := testEvent("protected", strings.Repeat("p", 200), now)
	id, err := store.enqueueOne(PriorityHigh, []v1.Event{protected})
	if err != nil {
		t.Fatal(err)
	}
	entryOnly := store.Stats().Bytes
	batch := v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "protected-batch", DeviceID: "device-1",
		BatchHash: strings.Repeat("c", 64), Signature: "sig", Events: []v1.Event{protected},
	}
	if err := store.SavePending(Pending{EntryID: id, Batch: batch}); err != nil {
		t.Fatal(err)
	}
	withPending := store.Stats().Bytes
	if withPending <= entryOnly {
		t.Fatalf("pending bytes not included: entry_only=%d with_pending=%d", entryOnly, withPending)
	}
	store.mu.Lock()
	store.maxBytes = withPending + 10
	store.mu.Unlock()
	newer := testEvent("newer", strings.Repeat("q", 200), now.Add(time.Second))
	if err := store.Enqueue(PriorityHigh, []v1.Event{newer}); err != nil {
		t.Fatalf("enqueue under protected capacity = %v", err)
	}
	if name, err := store.findEntryNameByIDLocked(id); err != nil || name == "" {
		t.Fatalf("protected pending entry was evicted: name=%q err=%v", name, err)
	}
	stats := store.Stats()
	if stats.DroppedEvents != 1 || stats.DroppedHigh != 1 {
		t.Fatalf("unexpected false/missing drop stats: %+v", stats)
	}
	if stats.Bytes != withPending {
		t.Fatalf("evicted newer entry accounting = %+v, want %d bytes", stats, withPending)
	}
}

func TestQuarantineIsBoundedAndIncludedInCapacity(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	if _, err := Open(dir, Options{MaxBytes: 10_000, Now: func() time.Time { return now }, Random: fixedRandom()}); err != nil {
		t.Fatal(err)
	}
	quarantineDir := filepath.Join(dir, "spool", "quarantine")
	old := filepath.Join(quarantineDir, "old.corrupt")
	if err := os.WriteFile(old, bytes.Repeat([]byte{'x'}, 3000), 0600); err != nil {
		t.Fatal(err)
	}
	timestamp := now.Add(-2 * time.Hour)
	if err := os.Chtimes(old, timestamp, timestamp); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, Options{MaxBytes: 10_000, Now: func() time.Time { return now }, Random: fixedRandom()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("oversized quarantine entry was not trimmed: %v", err)
	}
	if got := reopened.Stats().Bytes; got > reopened.maxBytes {
		t.Fatalf("total bytes %d exceed max %d", got, reopened.maxBytes)
	}
}

func TestSealUsesInjectedRandom(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	plaintext := []byte("encrypted-spool-test")
	first, err := seal(key, []byte(magicEntry), []byte("aad"), plaintext, fixedRandom())
	if err != nil {
		t.Fatal(err)
	}
	second, err := seal(key, []byte(magicEntry), []byte("aad"), plaintext, fixedRandom())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("seal ignored injected random source")
	}
}

func TestCorruptStatsAreQuarantinedWithoutBlockingStartup(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	store, err := Open(dir, Options{Now: func() time.Time { return now }, Random: fixedRandom()})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Enqueue(PriorityHigh, []v1.Event{testEvent("stats-corrupt", "value", now)}); err != nil {
		t.Fatal(err)
	}
	statsPath := filepath.Join(dir, "spool", "stats.sp1")
	if err := os.WriteFile(statsPath, []byte("corrupt-stats"), 0600); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, Options{Now: func() time.Time { return now }, Random: fixedRandom()})
	if err != nil {
		t.Fatalf("Open with corrupt stats: %v", err)
	}
	if reopened.Stats().CorruptEntries == 0 {
		t.Fatal("corrupt stats were not recorded")
	}
	quarantine, err := os.ReadDir(filepath.Join(dir, "spool", "quarantine"))
	if err != nil || len(quarantine) == 0 {
		t.Fatalf("corrupt stats were not quarantined: %v, %v", quarantine, err)
	}
}
