package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func TestPostgresStoreIntegration(t *testing.T) {
	dsn := os.Getenv("ARGUS_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("ARGUS_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	repository, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	suffixBytes := make([]byte, 6)
	_, _ = rand.Read(suffixBytes)
	suffix := hex.EncodeToString(suffixBytes)
	adminName := "argus_test_" + suffix
	if err := repository.EnsureLocalAdmin(ctx, LocalAdmin{
		Username: adminName, PasswordHash: "$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA",
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	tokenHash := "token-" + suffix
	if err := repository.CreateEnrollmentToken(ctx, EnrollmentToken{
		TokenHash: tokenHash, Label: "integration", CreatedBy: adminName, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	deviceID := "0190f5be-6c00-7000-8000-" + fmt.Sprintf("%012x", now.UnixNano())[:12]
	device, err := repository.EnrollDevice(ctx, tokenHash, Device{
		ID: deviceID, Hostname: "test-" + suffix, IP: "172.16.50.135", AgentVersion: "0.1.0",
		PublicKeyPEM: "test-key", CertificateFingerprint: "fingerprint", EnrolledAt: now,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	event := v1.Event{
		ID:            "0190f5be-6c00-7001-8000-" + fmt.Sprintf("%012x", now.UnixNano())[:12],
		SchemaVersion: v1.SchemaVersion, DeviceID: device.ID, Sequence: 1, CollectedAt: now,
		ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindClientHeartbeat,
		Host: v1.Host{Hostname: device.Hostname, IP: device.IP},
	}
	hash, err := v1.ChainHash("", []v1.Event{event})
	if err != nil {
		t.Fatal(err)
	}
	batch := v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "batch-" + suffix, DeviceID: device.ID,
		BatchHash: hash, Signature: "test-signature", Events: []v1.Event{event},
	}
	result, err := repository.AcceptBatch(ctx, device.ID, batch, now)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 1 || result.Replayed {
		t.Fatalf("first AcceptBatch = %#v", result)
	}
	result, err = repository.AcceptBatch(ctx, device.ID, batch, now)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Replayed || result.Inserted != 0 {
		t.Fatalf("replayed AcceptBatch = %#v", result)
	}
	event2 := event
	event2.Sequence = 2
	event2.ID = "0190f5be-6c00-7002-8000-" + fmt.Sprintf("%012x", now.UnixNano())[:12]
	// Reusing event.ID with a different batch must fail and roll back the chain.
	event2.ID = event.ID
	conflictHash, err := v1.ChainHash(hash, []v1.Event{event2})
	if err != nil {
		t.Fatal(err)
	}
	_, err = repository.AcceptBatch(ctx, device.ID, v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "conflict-" + suffix, DeviceID: device.ID,
		PrevChainHash: hash, BatchHash: conflictHash, Signature: "signature", Events: []v1.Event{event2},
	}, now.Add(time.Second))
	if err != ErrBatchConflict {
		t.Fatalf("conflicting AcceptBatch error = %v, want ErrBatchConflict", err)
	}
	event3 := event2
	event3.ID = "0190f5be-6c00-7002-8000-" + fmt.Sprintf("%012x", now.UnixNano())[:12]
	event3.CollectedAt = now.Add(time.Second)
	hash3, err := v1.ChainHash(hash, []v1.Event{event3})
	if err != nil {
		t.Fatalf("recovery hash = %q, err = %v", hash3, err)
	}
	result, err = repository.AcceptBatch(ctx, device.ID, v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "recovery-" + suffix, DeviceID: device.ID,
		PrevChainHash: hash, BatchHash: hash3, Signature: "signature", Events: []v1.Event{event3},
	}, now.Add(2*time.Second))
	if err != nil || result.Inserted != 1 {
		t.Fatalf("recovery AcceptBatch = %#v, err = %v", result, err)
	}
	events, err := repository.ListEvents(ctx, device.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Event.ID != event3.ID {
		t.Fatalf("ListEvents = %#v", events)
	}
}
