package archive

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/store"
)

func TestPostgresArchiveRolloverIntegration(t *testing.T) {
	dsn := os.Getenv("ARGUS_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("ARGUS_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	repository, err := store.OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	suffixRaw := make([]byte, 6)
	_, _ = rand.Read(suffixRaw)
	suffix := hex.EncodeToString(suffixRaw)
	now := time.Now().UTC().Truncate(time.Second)
	deviceID := "0190f5be-6c10-7000-8000-" + fmt.Sprintf("%012x", now.UnixNano())[:12]
	tokenHash := "archive-token-" + suffix
	if err := repository.CreateEnrollmentToken(ctx, store.EnrollmentToken{
		TokenHash: tokenHash, ExpiresAt: now.Add(time.Hour), CreatedBy: "archive-integration",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.EnrollDevice(ctx, tokenHash, store.Device{
		ID: deviceID, Hostname: "archive-" + suffix, IP: "172.16.50.135",
		AgentVersion: "test", PublicKeyPEM: "key", CertificateFingerprint: "fp", EnrolledAt: now,
	}, now); err != nil {
		t.Fatal(err)
	}
	old := now.Add(-40 * 24 * time.Hour)
	event := v1.Event{
		ID:            "0190f5be-6c10-7001-8000-" + fmt.Sprintf("%012x", now.UnixNano())[:12],
		SchemaVersion: v1.SchemaVersion, DeviceID: deviceID, Sequence: 1,
		CollectedAt: old, ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindContentMatch,
		Host:    v1.Host{Hostname: "archive-" + suffix, IP: "172.16.50.135"},
		Actor:   &v1.Actor{UID: 1000, EUID: 1000, Username: "alice"},
		Process: &v1.Process{PID: 1, PPID: 1, Executable: "/usr/bin/curl"},
		Flow:    &v1.Flow{DestinationIP: "93.184.216.34", DestinationPort: 443, Protocol: "tcp", Domain: "example.com"},
		Content: &v1.ContentEvidence{
			Visibility: v1.VisibilityScanned, RuleIDs: []string{"private-key-pem"},
			ContentType: "private_key", MatchCount: 1, MaskedHash: "hmac-sha256:" + strings.Repeat("a", 16),
		},
		Attributes: map[string]string{"tool": "curl"},
	}
	hash, err := v1.ChainHash("", []v1.Event{event})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.AcceptBatch(ctx, deviceID, v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "archive-" + suffix, DeviceID: deviceID,
		BatchHash: hash, Signature: "signature", Events: []v1.Event{event},
	}, now); err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(repository, Config{
		Directory: t.TempDir(), EncryptionKey: strings.Repeat("77", 32),
		SigningKey: strings.Repeat("88", 32), OnlineRetention: 30 * 24 * time.Hour,
		ArchiveRetention: 180 * 24 * time.Hour, BatchSize: 10,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	run, err := manager.Run(ctx, nil)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if run.Segments != 1 || run.EventsArchived != 1 || run.SegmentsPurged != 0 {
		t.Fatalf("run = %+v", run)
	}
	segments, err := repository.ListArchiveSegments(ctx, 10)
	if err != nil || len(segments) == 0 {
		t.Fatalf("ListArchiveSegments = %#v, %v", segments, err)
	}
	if _, err := manager.VerifySegment(ctx, segments[0].ID); err != nil {
		t.Fatalf("VerifySegment() error = %v", err)
	}
	remainingEvents, err := repository.ListEvents(ctx, deviceID, 10)
	if err != nil {
		t.Fatal(err)
	}
	alerts, err := repository.ListAlerts(ctx, "all", 500)
	if err != nil {
		t.Fatal(err)
	}
	alertWithoutEvent := false
	for _, alert := range alerts {
		if alert.DeviceID == deviceID && alert.Kind == "content_match" && alert.LastEventID == "" {
			alertWithoutEvent = true
		}
	}
	if len(remainingEvents) != 0 || !alertWithoutEvent {
		t.Fatalf("remaining=%d alertWithoutEvent=%t", len(remainingEvents), alertWithoutEvent)
	}
}
