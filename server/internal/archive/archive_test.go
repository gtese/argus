package archive

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/store"
)

func populateExpiredEvents(t *testing.T, repository *store.MemoryStore, collected time.Time) string {
	t.Helper()
	deviceID := "0190f5be-6c00-7000-8000-000000000010"
	if err := repository.CreateEnrollmentToken(context.Background(), store.EnrollmentToken{
		TokenHash: "token-hash", ExpiresAt: collected.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.EnrollDevice(context.Background(), "token-hash", store.Device{
		ID: deviceID, Hostname: "trivm110", IP: "172.16.50.110",
		AgentVersion: "test", PublicKeyPEM: "public", CertificateFingerprint: "fp",
		EnrolledAt: collected.Add(-time.Hour),
	}, collected.Add(-30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	prevHash := ""
	for sequence := uint64(1); sequence <= 2; sequence++ {
		event := v1.Event{
			ID:            []string{"0190f5be-6c00-7000-8000-000000000101", "0190f5be-6c00-7000-8000-000000000102"}[sequence-1],
			SchemaVersion: v1.SchemaVersion, DeviceID: deviceID, Sequence: sequence,
			CollectedAt: collected.Add(time.Duration(sequence-1) * time.Hour),
			ClockTrust:  v1.ClockTrustReliable, Kind: v1.EventKindClientHeartbeat,
			Host:       v1.Host{Hostname: "trivm110", IP: "172.16.50.110"},
			Attributes: map[string]string{"marker": "plain-archive-secret-marker"},
		}
		batch := v1.Batch{
			SchemaVersion: v1.SchemaVersion, BatchID: "0190f5be-6c00-7000-8000-0000000002" + string(rune('0'+sequence)),
			DeviceID: deviceID, Events: []v1.Event{event},
		}
		batch.PrevChainHash = prevHash
		hash, err := v1.ChainHash(prevHash, batch.Events)
		if err != nil {
			t.Fatal(err)
		}
		batch.BatchHash = hash
		prevHash = hash
		if _, err := repository.AcceptBatch(context.Background(), deviceID, batch, collected.Add(time.Hour)); err != nil {
			t.Fatalf("AcceptBatch(%d) error = %v", sequence, err)
		}
	}
	return deviceID
}

func TestArchiveEncryptsVerifiesChainsAndPurges(t *testing.T) {
	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	now := base
	repository := store.NewMemoryStore()
	populateExpiredEvents(t, repository, base.Add(-40*24*time.Hour))
	dir := t.TempDir()
	manager, err := NewManager(repository, Config{
		Directory: dir, EncryptionKey: strings.Repeat("11", 32), SigningKey: strings.Repeat("22", 32),
		OnlineRetention: 30 * 24 * time.Hour, ArchiveRetention: 180 * 24 * time.Hour,
		BatchSize: 1, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	run, err := manager.Run(context.Background(), nil)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if run.Segments != 2 || run.EventsArchived != 2 || run.Status != "succeeded" {
		t.Fatalf("run = %+v", run)
	}
	metrics, err := manager.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if metrics.OnlineEvents != 0 || metrics.Segments != 2 || metrics.UnverifiedSegments != 0 {
		t.Fatalf("metrics = %+v", metrics)
	}
	segments, err := manager.Segments(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(segments) != 2 || segments[1].PrevChainHash != segments[0].ChainHash {
		t.Fatalf("archive chain mismatch: %+v", segments)
	}
	path := filepath.Join(dir, segments[0].FileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("plain-archive-secret-marker")) {
		t.Fatal("archive file contains plaintext marker")
	}
	if _, err := manager.VerifySegment(context.Background(), segments[0].ID); err != nil {
		t.Fatalf("VerifySegment() error = %v", err)
	}
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 1
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.VerifySegment(context.Background(), segments[0].ID); err == nil {
		t.Fatal("tampered archive verified")
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	now = base.Add(200 * 24 * time.Hour)
	purgeRun, err := manager.Run(context.Background(), nil)
	if err != nil {
		t.Fatalf("purge Run() error = %v", err)
	}
	if purgeRun.SegmentsPurged != 2 {
		t.Fatalf("SegmentsPurged = %d, want 2", purgeRun.SegmentsPurged)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("purged file still exists: %v", err)
	}
	if _, err := manager.VerifySegment(context.Background(), segments[0].ID); err == nil {
		t.Fatal("purged segment verified")
	}
}

func TestArchiveDryRunKeepsEventsAndFiles(t *testing.T) {
	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	repository := store.NewMemoryStore()
	populateExpiredEvents(t, repository, base.Add(-40*24*time.Hour))
	manager, err := NewManager(repository, Config{
		Directory: t.TempDir(), EncryptionKey: strings.Repeat("33", 32), SigningKey: strings.Repeat("44", 32),
		OnlineRetention: 30 * 24 * time.Hour, BatchSize: 1, DryRun: true, Now: func() time.Time { return base },
	})
	if err != nil {
		t.Fatal(err)
	}
	run, err := manager.Run(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	metrics, _ := manager.Status(context.Background())
	if !run.DryRun || metrics.OnlineEvents != 2 || metrics.Segments != 0 ||
		run.EventsArchived != 2 || run.Segments != 2 || run.Details["partial"] != false {
		t.Fatalf("dry run changed state: run=%+v metrics=%+v", run, metrics)
	}
}

func TestArchiveReadbackFailureKeepsOnlineEvents(t *testing.T) {
	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	repository := store.NewMemoryStore()
	populateExpiredEvents(t, repository, base.Add(-40*24*time.Hour))
	dir := t.TempDir()
	manager, err := NewManager(repository, Config{
		Directory: dir, EncryptionKey: strings.Repeat("55", 32), SigningKey: strings.Repeat("66", 32),
		OnlineRetention: 30 * 24 * time.Hour, BatchSize: 10, Now: func() time.Time { return base },
	})
	if err != nil {
		t.Fatal(err)
	}
	manager.readSegment = func(string) ([]byte, error) {
		return []byte("corrupted-after-rename"), nil
	}
	run, err := manager.Run(context.Background(), nil)
	if err == nil || run.Status != "failed" {
		t.Fatalf("Run() = %+v, err=%v; want readback failure", run, err)
	}
	metrics, metricsErr := manager.Status(context.Background())
	if metricsErr != nil {
		t.Fatal(metricsErr)
	}
	if metrics.OnlineEvents != 2 || metrics.Segments != 0 {
		t.Fatalf("online data changed after failed readback: %+v", metrics)
	}
	entries, readErr := os.ReadDir(dir)
	if readErr != nil {
		t.Fatal(readErr)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".argus") {
			t.Fatalf("unverified promoted segment was left behind: %s", entry.Name())
		}
	}
}

type failFirstArchiveMark struct {
	store.ArchiveStore
	marks int
}

func (f *failFirstArchiveMark) MarkArchiveVerified(ctx context.Context, id string, at time.Time) error {
	f.marks++
	if f.marks == 1 {
		return errors.New("injected mark failure")
	}
	return f.ArchiveStore.MarkArchiveVerified(ctx, id, at)
}

func TestArchiveRecoversCommittedUnverifiedSegment(t *testing.T) {
	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	memory := store.NewMemoryStore()
	populateExpiredEvents(t, memory, base.Add(-40*24*time.Hour))
	repository := &failFirstArchiveMark{ArchiveStore: memory}
	manager, err := NewManager(repository, Config{
		Directory: t.TempDir(), EncryptionKey: strings.Repeat("77", 32), SigningKey: strings.Repeat("88", 32),
		OnlineRetention: 30 * 24 * time.Hour, BatchSize: 10, Now: func() time.Time { return base },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Run(context.Background(), nil); err == nil {
		t.Fatal("first Run() succeeded despite injected verification-mark failure")
	}
	metrics, err := manager.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if metrics.Segments != 1 || metrics.UnverifiedSegments != 1 || metrics.OnlineEvents != 0 {
		t.Fatalf("state after injected failure = %+v", metrics)
	}
	run, err := manager.Run(context.Background(), nil)
	if err != nil {
		t.Fatalf("recovery Run() error = %v", err)
	}
	if run.Details["recovered_segments"] != 1 {
		t.Fatalf("recovered details = %#v", run.Details)
	}
	metrics, err = manager.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if metrics.UnverifiedSegments != 0 || metrics.Segments != 1 {
		t.Fatalf("state after recovery = %+v", metrics)
	}
}
