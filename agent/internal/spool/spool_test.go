package spool

import (
	"bytes"
	"encoding/hex"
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
