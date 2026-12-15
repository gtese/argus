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

func TestPostgresReleaseTelemetryAndRollbackAudit(t *testing.T) {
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
	suffixBytes := make([]byte, 8)
	if _, err := rand.Read(suffixBytes); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(suffixBytes)
	now := time.Now().UTC().Truncate(time.Second)
	tokenHash := "release-token-" + suffix
	if err := repository.CreateEnrollmentToken(ctx, EnrollmentToken{
		TokenHash: tokenHash, Label: "release telemetry", CreatedBy: "system", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	deviceID := "0190f5be-6c10-7000-8000-" + fmt.Sprintf("%012x", now.UnixNano())[:12]
	device, err := repository.EnrollDevice(ctx, tokenHash, Device{
		ID: deviceID, Hostname: "release-" + suffix, IP: "172.16.50.135", AgentVersion: "0.2.0",
		PublicKeyPEM: "test-key", CertificateFingerprint: "fingerprint", EnrolledAt: now,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	event := v1.Event{
		ID:            "0190f5be-6c10-7001-8000-" + fmt.Sprintf("%012x", now.UnixNano())[:12],
		SchemaVersion: v1.SchemaVersion, DeviceID: device.ID, Sequence: 1, CollectedAt: now,
		ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindClientHeartbeat,
		Host: v1.Host{Hostname: device.Hostname, IP: device.IP},
		Attributes: map[string]string{
			"agent_version": "0.2.0", "update_state": "rolled_back",
			"previous_version": "0.2.0", "update_target_version": "0.3.0",
			"rollback_count": "1", "update_error": "activation timed out",
			"last_release_check_at": now.Format(time.RFC3339Nano),
		},
	}
	hash, err := v1.ChainHash("", []v1.Event{event})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.AcceptBatch(ctx, device.ID, v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "release-batch-" + suffix,
		DeviceID: device.ID, BatchHash: hash, Signature: "test-signature", Events: []v1.Event{event},
	}, now); err != nil {
		t.Fatal(err)
	}
	updated, err := repository.GetDevice(ctx, device.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.UpdateState != "rolled_back" || updated.PreviousVersion != "0.2.0" ||
		updated.UpdateTargetVersion != "0.3.0" || updated.RollbackCount != 1 ||
		updated.UpdateError != "activation timed out" || updated.LastReleaseCheckAt == nil {
		t.Fatalf("device release telemetry = %#v", updated)
	}
	var auditCount int
	if err := repository.pool.QueryRow(ctx, `
		SELECT count(*) FROM admin_audit
		WHERE actor=$1 AND action='release.rollback' AND target=$2`,
		"device:"+device.ID, device.Hostname).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatalf("rollback audit count = %d, want 1", auditCount)
	}
}
