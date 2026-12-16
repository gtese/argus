package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func TestPostgresQuietHeartbeatAndProcessWhitelistIntegration(t *testing.T) {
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
	if _, err := rand.Read(suffixBytes); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(suffixBytes)
	now := time.Now().UTC().Truncate(time.Second)

	entries, err := repository.ListProcessWhitelist(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defaultFound := false
	for _, entry := range entries {
		if entry.Executable == "/usr/sbin/chronyd" && entry.Enabled {
			defaultFound = true
		}
	}
	if !defaultFound {
		t.Fatal("migration did not seed the enabled /usr/sbin/chronyd whitelist entry")
	}

	executable := "/opt/argus-tests/" + suffix + "/worker"
	created, err := repository.CreateProcessWhitelist(ctx, ProcessWhitelistEntry{
		Executable: executable, Label: "integration worker", Reason: "integration test",
		Enabled: true, CreatedBy: "admin", CreatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = repository.DeleteProcessWhitelist(ctx, created.ID, "admin", "test cleanup", now)
	}()
	if _, err := repository.CreateProcessWhitelist(ctx, ProcessWhitelistEntry{
		Executable: executable, Reason: "duplicate", Enabled: true, CreatedBy: "admin", CreatedAt: now,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate error = %v, want ErrConflict", err)
	}
	disabledExecutable := "/opt/argus-tests/" + suffix + "/disabled"
	disabled, err := repository.CreateProcessWhitelist(ctx, ProcessWhitelistEntry{
		Executable: disabledExecutable, Label: "disabled integration worker", Reason: "integration test",
		Enabled: false, CreatedBy: "admin", CreatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = repository.DeleteProcessWhitelist(ctx, disabled.ID, "admin", "test cleanup", now)
	}()

	tokenHash := "process-whitelist-token-" + suffix
	if err := repository.CreateEnrollmentToken(ctx, EnrollmentToken{
		TokenHash: tokenHash, Label: "process whitelist integration",
		CreatedBy: "system", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	device, err := repository.EnrollDevice(ctx, tokenHash, Device{
		ID:         "0190f5be-6c20-7000-8000-" + suffix,
		Hostname:   "process-whitelist-" + suffix,
		IP:         "172.16.50.135",
		EnrolledAt: now,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	previousHash := ""
	accept := func(events []v1.Event, receivedAt time.Time) {
		t.Helper()
		hash, hashErr := v1.ChainHash(previousHash, events)
		if hashErr != nil {
			t.Fatal(hashErr)
		}
		batchID := fmt.Sprintf("quiet-%s-%d", suffix, events[0].Sequence)
		if _, acceptErr := repository.AcceptBatch(ctx, device.ID, v1.Batch{
			SchemaVersion: v1.SchemaVersion, BatchID: batchID, DeviceID: device.ID,
			PrevChainHash: previousHash, BatchHash: hash, Signature: "test-signature",
			Events: events,
		}, receivedAt); acceptErr != nil {
			t.Fatalf("AcceptBatch(%s): %v", batchID, acceptErr)
		}
		previousHash = hash
	}
	newEventID := func() string {
		t.Helper()
		id, idErr := newUUID()
		if idErr != nil {
			t.Fatal(idErr)
		}
		return id
	}

	heartbeat := v1.Event{
		ID: newEventID(), SchemaVersion: v1.SchemaVersion, DeviceID: device.ID,
		Sequence: 1, CollectedAt: now, ClockTrust: v1.ClockTrustReliable,
		Kind: v1.EventKindClientHeartbeat,
		Host: v1.Host{Hostname: device.Hostname, IP: device.IP},
		Attributes: map[string]string{
			"spool_bytes": "1", "spool_max_bytes": "100",
		},
	}
	heartbeatReceived := now.Add(10 * time.Second)
	accept([]v1.Event{heartbeat}, heartbeatReceived)

	updatedDevice, err := repository.GetDevice(ctx, device.ID)
	if err != nil || updatedDevice.LastSeenAt == nil || !updatedDevice.LastSeenAt.Equal(heartbeatReceived) {
		t.Fatalf("device after heartbeat = %#v, %v", updatedDevice, err)
	}
	normal, _, err := repository.ListEventsPage(ctx, EventQuery{DeviceID: device.ID, Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(normal) != 0 {
		t.Fatalf("heartbeat appeared in normal events: %#v", normal)
	}
	internal, _, err := repository.ListEventsPage(ctx, EventQuery{
		DeviceID: device.ID, Kind: string(v1.EventKindClientHeartbeat),
		Limit: 20, IncludeInternal: true,
	})
	if err != nil || len(internal) != 1 || internal[0].Event.ID != heartbeat.ID || !internal[0].Internal {
		t.Fatalf("internal heartbeat events = %#v, %v", internal, err)
	}

	networkEvent := func(sequence uint64, executable, destination string, at time.Time) v1.Event {
		return v1.Event{
			ID: newEventID(), SchemaVersion: v1.SchemaVersion, DeviceID: device.ID,
			Sequence: sequence, CollectedAt: at, ClockTrust: v1.ClockTrustReliable,
			Kind:    v1.EventKindNetworkConnect,
			Host:    v1.Host{Hostname: device.Hostname, IP: device.IP},
			Actor:   &v1.Actor{UID: 1000, EUID: 1000, Username: "alice"},
			Process: &v1.Process{PID: int(sequence) + 100, PPID: 1, Executable: executable},
			Flow: &v1.Flow{
				SourceIP: device.IP, DestinationIP: destination, DestinationPort: 443,
				Protocol: "tcp", DomainVisibility: v1.VisibilityNone,
			},
		}
	}
	whitelisted := networkEvent(2, executable, "199.232.161.91", now.Add(20*time.Second))
	accept([]v1.Event{whitelisted}, now.Add(20*time.Second))
	disabledNetwork := networkEvent(3, disabledExecutable, "199.232.161.92", now.Add(30*time.Second))
	accept([]v1.Event{disabledNetwork}, now.Add(30*time.Second))

	content := v1.Event{
		ID: newEventID(), SchemaVersion: v1.SchemaVersion, DeviceID: device.ID,
		Sequence: 4, CollectedAt: now.Add(40 * time.Second), ClockTrust: v1.ClockTrustReliable,
		Kind:    v1.EventKindContentMatch,
		Host:    v1.Host{Hostname: device.Hostname, IP: device.IP},
		Actor:   &v1.Actor{UID: 1000, EUID: 1000, Username: "alice"},
		Process: &v1.Process{PID: 104, PPID: 1, Executable: executable},
		Flow: &v1.Flow{
			DestinationIP: "93.184.216.34", DestinationPort: 443, Protocol: "tcp",
			Domain: "example.com", DomainVisibility: v1.VisibilityKnown,
		},
		Content: &v1.ContentEvidence{
			Visibility: v1.VisibilityScanned, RuleIDs: []string{"private-key-pem"},
			ContentType: "private_key", MatchCount: 1,
			MaskedHash: "hmac-sha256:" + strings.Repeat("b", 16),
		},
		Attributes: map[string]string{"tool": "test"},
	}
	accept([]v1.Event{content}, now.Add(40*time.Second))

	alertCount := func(kind, destination string) int {
		t.Helper()
		var count int
		if queryErr := repository.pool.QueryRow(ctx, `
			SELECT count(*) FROM alerts
			WHERE device_id=$1::uuid AND kind=$2 AND host(destination_ip)=$3`,
			device.ID, kind, destination).Scan(&count); queryErr != nil {
			t.Fatal(queryErr)
		}
		return count
	}
	if count := alertCount("external_destination", "199.232.161.91"); count != 0 {
		t.Fatalf("whitelisted external alerts = %d, want 0", count)
	}
	if count := alertCount("external_destination", "199.232.161.92"); count != 1 {
		t.Fatalf("disabled whitelist external alerts = %d, want 1", count)
	}
	if count := alertCount("content_match", "93.184.216.34"); count != 1 {
		t.Fatalf("whitelisted process content alerts = %d, want 1", count)
	}
	storedEvents, _, err := repository.ListEventsPage(ctx, EventQuery{
		DeviceID: device.ID, Kind: string(v1.EventKindNetworkConnect), Limit: 20,
	})
	if err != nil || len(storedEvents) != 2 {
		t.Fatalf("stored whitelisted network events = %#v, %v", storedEvents, err)
	}
	foundWhitelisted := false
	for _, record := range storedEvents {
		if record.Event.ID == whitelisted.ID {
			foundWhitelisted = true
		}
	}
	if !foundWhitelisted {
		t.Fatal("suppressed whitelisted network event was not retained")
	}

	if _, err := repository.DeleteProcessWhitelist(ctx, created.ID, "admin", " ", now); err == nil {
		t.Fatal("delete without reason accepted")
	}
	deleted, err := repository.DeleteProcessWhitelist(ctx, created.ID, "admin", " integration complete ", now)
	if err != nil {
		t.Fatal(err)
	}
	if deleted.Entry.ID != created.ID || deleted.DeleteReason != "integration complete" {
		t.Fatalf("delete result = %#v", deleted)
	}
	if _, err := repository.DeleteProcessWhitelist(ctx, created.ID, "admin", "again", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete error = %v, want ErrNotFound", err)
	}
}
