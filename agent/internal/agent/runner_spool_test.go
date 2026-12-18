package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gtese/argus/agent/internal/behavior"
	"github.com/gtese/argus/agent/internal/spool"
	"github.com/gtese/argus/agent/internal/state"
	v1 "github.com/gtese/argus/contracts/v1"
)

func spoolTestRunner(t *testing.T, sender BatchSender) (*Runner, *spool.Store, *state.Store) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store := state.New(dir)
	encrypted, err := spool.Open(dir, spool.Options{})
	if err != nil {
		t.Fatal(err)
	}
	options := RunOptions{
		DeviceID: "device-1", AgentVersion: "0.2.1", Interval: time.Minute, Key: key,
		Now: func() time.Time { return time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC) },
	}
	return &Runner{
		Store: store, Spool: encrypted, Collector: staticCollector{snapshot: testSnapshot()},
		Sender: sender, Options: options,
	}, encrypted, store
}

func TestRunnerSpoolReplaysExactPendingAfterAmbiguousUpload(t *testing.T) {
	captured := &recordingSender{}
	first, encrypted, store := spoolTestRunner(t, captureThenFail{sender: captured})
	if _, err := first.SendOnce(context.Background()); err == nil {
		t.Fatal("SendOnce succeeded after ambiguous transport failure")
	}
	cursor, err := store.LoadCursor()
	if err != nil || cursor.NextSequence != 1 || cursor.PrevHash != "" {
		t.Fatalf("cursor after failed upload = %+v, %v", cursor, err)
	}
	pending, err := encrypted.LoadPending()
	if err != nil || pending == nil {
		t.Fatalf("encrypted pending = %#v, %v", pending, err)
	}
	if encrypted.Stats().Entries == 0 {
		t.Fatal("spool entry disappeared before acknowledgement")
	}
	raw, err := os.ReadFile(filepath.Join(store.Dir, "spool", "pending", "pending.sp1"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "client.heartbeat") || strings.Contains(string(raw), "inventory.sudo") {
		t.Fatal("pending spool contains readable event content")
	}

	successful := &recordingSender{}
	second := &Runner{
		Store: first.Store, Spool: first.Spool, Collector: first.Collector,
		Sender: successful, Options: first.Options,
	}
	replayed, err := second.SendOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(captured.batches) != 1 || len(successful.batches) != 1 ||
		!reflect.DeepEqual(captured.batches[0], successful.batches[0]) ||
		!reflect.DeepEqual(captured.batches[0], replayed) {
		t.Fatalf("pending batch was not replayed exactly")
	}
	if encrypted.Stats().Entries != 0 {
		t.Fatalf("acknowledged entry remains in spool: %+v", encrypted.Stats())
	}
}

func TestRunnerSpoolContinuesCollectingWhileOffline(t *testing.T) {
	sender := &recordingSender{err: errors.New("platform offline")}
	runner, encrypted, store := spoolTestRunner(t, sender)
	if _, err := runner.SendOnce(context.Background()); err == nil {
		t.Fatal("offline SendOnce succeeded")
	}
	before := encrypted.Stats().Entries
	if err := runner.collectIntoSpool(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := encrypted.Stats().Entries; got <= before {
		t.Fatalf("offline collection did not grow spool: before=%d after=%d", before, got)
	}
	sender.err = nil
	for encrypted.HasEntries() {
		if _, err := runner.SendOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	cursor, err := store.LoadCursor()
	if err != nil {
		t.Fatal(err)
	}
	if cursor.NextSequence <= 1 {
		t.Fatalf("drained batches did not advance cursor: %+v", cursor)
	}
}

func TestRunnerSpoolMigratesLegacyPlaintextPending(t *testing.T) {
	sender := &recordingSender{}
	runner, encrypted, store := spoolTestRunner(t, sender)
	legacy, err := BuildBatch(testSnapshot(), 1, "", runner.Options)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SavePendingBatch(legacy); err != nil {
		t.Fatal(err)
	}
	replayed, err := runner.SendOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(sender.batches) != 1 || !reflect.DeepEqual(sender.batches[0], legacy) ||
		!reflect.DeepEqual(replayed, legacy) {
		t.Fatal("legacy pending batch was not replayed exactly")
	}
	if _, err := os.Stat(filepath.Join(store.Dir, "pending-batch.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy plaintext pending file still exists: %v", err)
	}
	if encrypted.Stats().Entries != 0 {
		t.Fatal("migrated entry remains after acknowledgement")
	}
}

func TestRunnerSpoolRecoversCrashAfterEncryptedPendingBeforeLegacyCleanup(t *testing.T) {
	sender := &recordingSender{}
	runner, encrypted, store := spoolTestRunner(t, sender)
	legacy, err := BuildBatch(testSnapshot(), 1, "", runner.Options)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SavePendingBatch(legacy); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash after the encrypted pending batch was persisted but
	// before the plaintext legacy file was removed.
	if err := encrypted.AdoptLegacyPending(legacy); err != nil {
		t.Fatal(err)
	}
	if err := runner.migrateLegacyPending(); err != nil {
		t.Fatalf("migrateLegacyPending() after crash = %v", err)
	}
	if _, err := os.Stat(filepath.Join(store.Dir, "pending-batch.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy pending file remains after recovery: %v", err)
	}
	replayed, err := runner.SendOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(sender.batches) != 1 || !reflect.DeepEqual(sender.batches[0], legacy) ||
		!reflect.DeepEqual(replayed, legacy) {
		t.Fatal("recovered legacy pending batch was not replayed exactly")
	}
	if encrypted.Stats().Entries != 0 {
		t.Fatalf("entry remains after acknowledgement: %+v", encrypted.Stats())
	}
}

type sequenceBehaviorCollector struct {
	coverages []behavior.Coverage
}

func (c *sequenceBehaviorCollector) Start(context.Context) error { return nil }

func (c *sequenceBehaviorCollector) Collect(context.Context) ([]behavior.Record, behavior.Coverage, error) {
	if len(c.coverages) == 0 {
		return nil, behavior.Coverage{Mode: "test"}, nil
	}
	coverage := c.coverages[0]
	c.coverages = c.coverages[1:]
	return nil, coverage, nil
}

func TestRunnerSpoolOnlyEmitsDegradedEventForNewCoverageState(t *testing.T) {
	sender := &recordingSender{}
	runner, encrypted, _ := spoolTestRunner(t, sender)
	runner.Behavior = &sequenceBehaviorCollector{coverages: []behavior.Coverage{
		{Mode: "ebpf", Degraded: true, Reasons: []string{"event_buffer_overflow"}, Dropped: 3},
		{Mode: "ebpf", Degraded: true, Reasons: []string{"event_buffer_overflow"}, Dropped: 3},
	}}

	if err := runner.collectIntoSpool(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := runner.collectIntoSpool(context.Background()); err != nil {
		t.Fatal(err)
	}
	for encrypted.HasEntries() {
		if _, err := runner.SendOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}

	degradedEvents := 0
	heartbeats := 0
	degradedHeartbeats := 0
	for _, batch := range sender.batches {
		for _, event := range batch.Events {
			switch event.Kind {
			case v1.EventKindClientDegraded:
				degradedEvents++
			case v1.EventKindClientHeartbeat:
				heartbeats++
				if event.Attributes["behavior_degraded"] == "true" {
					degradedHeartbeats++
				}
			}
		}
	}
	if degradedEvents != 1 {
		t.Fatalf("emitted %d degraded events for one unchanged coverage state, want 1", degradedEvents)
	}
	if heartbeats != 2 || degradedHeartbeats != 2 {
		t.Fatalf("heartbeats=%d degradedHeartbeats=%d, want both samples to retain degraded state", heartbeats, degradedHeartbeats)
	}
}

func TestUrgentSubmissionKindsExcludeHeartbeatAndProcessDetail(t *testing.T) {
	normal := v1.Batch{Events: []v1.Event{
		{Kind: v1.EventKindClientHeartbeat},
		{Kind: v1.EventKindProcessExec},
		{Kind: v1.EventKindNetworkConnect},
	}}
	if batchHasHighPriority(normal) {
		t.Fatal("normal heartbeat/process batch was treated as urgent")
	}
	for _, kind := range []v1.EventKind{v1.EventKindAuthFailure, v1.EventKindSudoExec, v1.EventKindContentMatch} {
		if !batchHasHighPriority(v1.Batch{Events: []v1.Event{{Kind: kind}}}) {
			t.Fatalf("%s was not treated as urgent", kind)
		}
	}
}

func TestWaitContextWakeReturnsImmediatelyOnNetworkChange(t *testing.T) {
	wake := make(chan struct{}, 1)
	start := time.Now()
	done := make(chan bool, 1)
	go func() {
		woke, ok := waitContextWake(context.Background(), time.Hour, wake)
		done <- ok && woke
	}()
	time.Sleep(10 * time.Millisecond)
	wake <- struct{}{}
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("wake did not report context change")
		}
		if time.Since(start) > time.Second {
			t.Fatal("context wake waited for long interval")
		}
	case <-time.After(time.Second):
		t.Fatal("context wake did not interrupt wait")
	}
}
