package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/gtese/argus/agent/internal/inventory"
	"github.com/gtese/argus/agent/internal/state"
	v1 "github.com/gtese/argus/contracts/v1"
)

func TestRunnerSuppressesUnchangedInventoryAcrossRestart(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	sender := &recordingSender{}
	now := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	newRunner := func(snapshot inventory.Snapshot) *Runner {
		return &Runner{
			Store:     state.New(dir),
			Collector: staticCollector{snapshot: snapshot},
			Sender:    sender,
			Options: RunOptions{
				DeviceID: "device-1", AgentVersion: "0.5.0",
				Interval: time.Minute, Key: key,
				Now: func() time.Time { return now },
			},
		}
	}

	snapshot := testSnapshot()
	first, err := newRunner(snapshot).SendOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := inventoryEventCount(first); got != 3 {
		t.Fatalf("first baseline inventory events = %d, want 3", got)
	}
	if countKind(first, v1.EventKindClientHeartbeat) != 1 {
		t.Fatal("first baseline omitted heartbeat")
	}

	// A new Runner and state.Store instance simulates an agent restart.
	second, err := newRunner(snapshot).SendOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if inventoryEventCount(second) != 0 {
		t.Fatalf("unchanged restart emitted %d inventory events", inventoryEventCount(second))
	}
	if countKind(second, v1.EventKindClientHeartbeat) != 1 || len(second.Events) != 1 {
		t.Fatalf("unchanged batch = %#v, want heartbeat only", second.Events)
	}

	changed := snapshot
	changed.SudoMembers = []string{"admin", "ops", "new-user"}
	third, err := newRunner(changed).SendOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if countKind(third, v1.EventKindInventorySudo) != 1 || len(third.Events) != 2 {
		t.Fatalf("changed batch = %#v, want heartbeat plus sudo inventory", third.Events)
	}
	if countKind(third, v1.EventKindInventoryFW) != 0 || countKind(third, v1.EventKindInventoryPatch) != 0 {
		t.Fatal("unchanged firewall or patch inventory was re-emitted")
	}

	fourth, err := newRunner(changed).SendOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(fourth.Events) != 1 || countKind(fourth, v1.EventKindClientHeartbeat) != 1 {
		t.Fatalf("post-change restart batch = %#v, want heartbeat only", fourth.Events)
	}
	if len(sender.batches) != 4 {
		t.Fatalf("sent batches = %d, want 4", len(sender.batches))
	}
}

func TestFailedInventoryUploadDoesNotCommitDigest(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	options := RunOptions{
		DeviceID: "device-1", AgentVersion: "0.5.0", Interval: time.Minute, Key: key,
		Now: func() time.Time { return time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC) },
	}
	failing := &recordingSender{err: context.DeadlineExceeded}
	first := &Runner{
		Store: state.New(dir), Collector: staticCollector{snapshot: testSnapshot()},
		Sender: failing, Options: options,
	}
	if _, err := first.SendOnce(context.Background()); err == nil {
		t.Fatal("SendOnce succeeded with failing sender")
	}
	digests, err := state.New(dir).LoadInventoryDigests()
	if err != nil {
		t.Fatal(err)
	}
	if len(digests) != 0 {
		t.Fatalf("digests committed before acknowledgement: %#v", digests)
	}
	second := &Runner{
		Store: state.New(dir), Collector: staticCollector{snapshot: testSnapshot()},
		Sender: &recordingSender{}, Options: options,
	}
	replayed, err := second.SendOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if inventoryEventCount(replayed) != 3 {
		t.Fatalf("replayed batch inventory events = %d, want 3", inventoryEventCount(replayed))
	}
}

func inventoryEventCount(batch v1.Batch) int {
	count := 0
	for _, event := range batch.Events {
		if isInventoryEvent(event.Kind) {
			count++
		}
	}
	return count
}

func countKind(batch v1.Batch, kind v1.EventKind) int {
	count := 0
	for _, event := range batch.Events {
		if event.Kind == kind {
			count++
		}
	}
	return count
}
