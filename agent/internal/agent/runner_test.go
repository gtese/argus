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

	"github.com/gtese/argus/agent/internal/inventory"
	"github.com/gtese/argus/agent/internal/state"
	v1 "github.com/gtese/argus/contracts/v1"
)

type staticCollector struct {
	snapshot inventory.Snapshot
	err      error
}

func TestRunnerReusesExactPendingBatchAfterAmbiguousUpload(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := state.New(t.TempDir())
	options := RunOptions{
		DeviceID: "device-1", AgentVersion: "0.1.1", Interval: time.Minute, Key: key,
		Now: func() time.Time { return time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC) },
	}
	firstSender := &recordingSender{}
	first := &Runner{
		Store: store, Collector: staticCollector{snapshot: testSnapshot()}, Sender: captureThenFail{sender: firstSender},
		Options: options,
	}
	if _, err := first.SendOnce(context.Background()); err == nil {
		t.Fatal("SendOnce succeeded after ambiguous transport failure")
	}
	if len(firstSender.batches) != 1 {
		t.Fatalf("server captured %d batches, want 1", len(firstSender.batches))
	}
	cursor, err := store.LoadCursor()
	if err != nil {
		t.Fatal(err)
	}
	if cursor.NextSequence != 1 || cursor.PrevHash != "" {
		t.Fatalf("ambiguous upload advanced cursor: %+v", cursor)
	}

	secondSender := &recordingSender{}
	second := &Runner{
		Store: store, Collector: staticCollector{snapshot: testSnapshot()}, Sender: secondSender,
		Options: options,
	}
	replayed, err := second.SendOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(secondSender.batches) != 1 || !reflect.DeepEqual(secondSender.batches[0], firstSender.batches[0]) || !reflect.DeepEqual(replayed, firstSender.batches[0]) {
		t.Fatalf("pending batch was not replayed exactly\nfirst=%+v\nsecond=%+v", firstSender.batches[0], replayed)
	}
	pending, err := store.LoadPendingBatch()
	if err != nil {
		t.Fatal(err)
	}
	if pending != nil {
		t.Fatal("pending batch remained after successful acknowledgement and cursor commit")
	}
}

func TestRunnerClearsPendingBatchAfterCursorAlreadyCommitted(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := state.New(t.TempDir())
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	options := RunOptions{
		DeviceID: "device-1", AgentVersion: "0.1.1", Interval: time.Minute, Key: key,
		Now: func() time.Time { return now },
	}
	old, err := BuildBatch(testSnapshot(), 1, "", options)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SavePendingBatch(old); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveCursor(state.Cursor{NextSequence: nextSequence(old), PrevHash: old.BatchHash}); err != nil {
		t.Fatal(err)
	}
	sender := &recordingSender{}
	runner := &Runner{
		Store: store, Collector: staticCollector{snapshot: testSnapshot()}, Sender: sender, Options: options,
	}
	batch, err := runner.SendOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(sender.batches) != 1 || batch.Events[0].Sequence != nextSequence(old) {
		t.Fatalf("runner replayed acknowledged pending batch: %+v", batch)
	}
}

type captureThenFail struct {
	sender *recordingSender
}

func (s captureThenFail) Send(ctx context.Context, batch v1.Batch) error {
	_ = s.sender.Send(ctx, batch)
	return errors.New("connection closed after server accepted batch")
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

func TestSendOnceConfirmsActivationOnlyAfterServerAcceptsHeartbeat(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sender := &recordingSender{err: errors.New("offline")}
	confirmed := ""
	runner := &Runner{
		Store:     state.New(t.TempDir()),
		Collector: staticCollector{snapshot: testSnapshot()},
		Sender:    sender,
		Options: RunOptions{
			DeviceID: "device-1", AgentVersion: "1.2.3", Interval: time.Minute, Key: key,
			Now: func() time.Time { return time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC) },
		},
		OnHeartbeatSent: func(version string) error {
			confirmed = version
			return nil
		},
	}
	if _, err := runner.SendOnce(context.Background()); err == nil {
		t.Fatal("offline send succeeded")
	}
	if confirmed != "" {
		t.Fatalf("activation confirmed before accepted heartbeat: %q", confirmed)
	}
	sender.err = nil
	if _, err := runner.SendOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if confirmed != "1.2.3" {
		t.Fatalf("confirmed version = %q", confirmed)
	}
}

func TestStalePendingHeartbeatCannotConfirmNewBinary(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := state.New(t.TempDir())
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	sender := &recordingSender{err: errors.New("offline")}
	oldBinary := &Runner{
		Store: store, Collector: staticCollector{snapshot: testSnapshot()}, Sender: sender,
		Options: RunOptions{
			DeviceID: "device-1", AgentVersion: "1.2.3", Interval: time.Minute, Key: key,
			Now: func() time.Time { return now },
		},
	}
	if _, err := oldBinary.SendOnce(context.Background()); err == nil {
		t.Fatal("setup send unexpectedly succeeded")
	}
	if pending, err := store.LoadPendingBatch(); err != nil || pending == nil {
		t.Fatalf("stale pending batch missing: %v", err)
	}

	sender.err = nil
	confirmed := ""
	newBinary := &Runner{
		Store: store, Collector: staticCollector{snapshot: testSnapshot()}, Sender: sender,
		Options: RunOptions{
			DeviceID: "device-1", AgentVersion: "1.3.0", Interval: time.Minute, Key: key,
			Now: func() time.Time { return now },
		},
		OnHeartbeatSent: func(version string) error {
			confirmed = version
			return nil
		},
	}
	if _, err := newBinary.SendOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if confirmed != "1.2.3" {
		t.Fatalf("accepted heartbeat version = %q, want stale 1.2.3", confirmed)
	}
	if confirmed == newBinary.Options.AgentVersion {
		t.Fatal("new binary was confirmed from a heartbeat generated by the old binary")
	}
}

type hangingColdDNF struct {
	finished chan struct{}
}

func (r *hangingColdDNF) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name == "dnf" && strings.Contains(strings.Join(args, " "), "check-update") {
		<-ctx.Done()
		close(r.finished)
		return nil, ctx.Err()
	}
	return nil, errors.New("optional inventory unavailable")
}

func TestSendOnceReachesHeartbeatWithinDeploymentWindowWhenColdDNFHangs(t *testing.T) {
	root := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	dnf := &hangingColdDNF{finished: make(chan struct{})}
	inventoryCollector := &inventory.Collector{
		Hostname:                  "trivm134.tri.local",
		IP:                        "172.16.50.134",
		OSReleasePath:             write("os-release", "NAME=\"Rocky Linux\"\nVERSION_ID=\"8.10\"\n"),
		KernelPath:                write("kernel", "4.18.0-test\n"),
		PasswdPath:                write("passwd", "root:x:0:0::/root:/bin/bash\n"),
		GroupPath:                 write("group", "root:x:0:\n"),
		SudoersPath:               write("sudoers", "root ALL=(ALL) ALL\n"),
		SudoersDir:                root,
		RebootMarkers:             []string{filepath.Join(root, "missing-reboot-marker")},
		Runner:                    dnf,
		PrimaryIP:                 func() (string, error) { return "172.16.50.134", nil },
		UpdateCheckTimeout:        25 * time.Millisecond,
		OptionalCollectionTimeout: 500 * time.Millisecond,
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sender := &recordingSender{}
	runner := &Runner{
		Store:     state.New(t.TempDir()),
		Collector: inventoryCollector,
		Sender:    sender,
		Options: RunOptions{
			DeviceID: "device-134", AgentVersion: "1.2.3", Interval: time.Minute, Key: key,
			Now: func() time.Time { return time.Date(2026, 12, 16, 5, 42, 39, 0, time.UTC) },
		},
	}
	started := time.Now()
	batch, err := runner.SendOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("first heartbeat exceeded deployment window: %s", elapsed)
	}
	if len(sender.batches) != 1 || batch.Events[0].Kind != v1.EventKindClientHeartbeat ||
		batch.Events[0].Attributes["update_check"] != "unavailable" {
		t.Fatalf("first accepted batch = %+v", batch)
	}
	select {
	case <-dnf.finished:
	case <-time.After(time.Second):
		t.Fatal("timed-out DNF check did not receive cancellation")
	}
}
