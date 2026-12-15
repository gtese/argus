package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/gtese/argus/agent/internal/inventory"
	"github.com/gtese/argus/agent/internal/state"
	v1 "github.com/gtese/argus/contracts/v1"
)

type staticCollector struct {
	snapshot inventory.Snapshot
	err      error
}

func (s staticCollector) Collect(context.Context) (inventory.Snapshot, error) {
	return s.snapshot, s.err
}

type recordingSender struct {
	batches []v1.Batch
	err     error
}

func (s *recordingSender) Send(_ context.Context, batch v1.Batch) error {
	if s.err != nil {
		return s.err
	}
	s.batches = append(s.batches, batch)
	return nil
}

func TestSendOncePersistsCursorOnlyAfterSuccessfulUpload(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := state.New(t.TempDir())
	sender := &recordingSender{}
	runner := &Runner{
		Store:     store,
		Collector: staticCollector{snapshot: testSnapshot()},
		Sender:    sender,
		Options: RunOptions{
			DeviceID: "device-1", AgentVersion: "0.1.0", Interval: time.Minute, Key: key,
			Now: func() time.Time { return time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC) },
		},
	}
	batch, err := runner.SendOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	cursor, err := store.LoadCursor()
	if err != nil {
		t.Fatal(err)
	}
	if cursor.NextSequence != 5 || cursor.PrevHash != batch.BatchHash {
		t.Fatalf("cursor = %+v", cursor)
	}
	if len(sender.batches) != 1 {
		t.Fatalf("sent batches = %d", len(sender.batches))
	}

	store2 := state.New(t.TempDir())
	runner.Store = store2
	sender.err = errors.New("offline")
	if _, err := runner.SendOnce(context.Background()); err == nil {
		t.Fatal("SendOnce succeeded while sender was offline")
	}
	cursor, err = store2.LoadCursor()
	if err != nil {
		t.Fatal(err)
	}
	if cursor.NextSequence != 1 || cursor.PrevHash != "" {
		t.Fatalf("failed upload changed cursor: %+v", cursor)
	}
}
