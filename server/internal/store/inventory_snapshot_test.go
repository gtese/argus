package store

import (
	"context"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func TestDeviceInventorySnapshotSurvivesEventHistoryRemoval(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	memory := NewMemoryStore()
	if err := memory.CreateEnrollmentToken(ctx, EnrollmentToken{
		TokenHash: "inventory-token", Label: "test", CreatedBy: "admin", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	deviceID := "0190f5be-6c00-7000-8000-000000000210"
	if _, err := memory.EnrollDevice(ctx, "inventory-token", Device{
		ID: deviceID, Hostname: "trivm110.tri.local", IP: "172.16.50.110",
		AgentVersion: "0.4.5", PublicKeyPEM: "key", CertificateFingerprint: "fp", EnrolledAt: now,
	}, now); err != nil {
		t.Fatal(err)
	}
	patch := v1.Event{
		ID: "0190f5be-6c00-7001-8000-000000000210", SchemaVersion: v1.SchemaVersion,
		DeviceID: deviceID, Sequence: 1, CollectedAt: now, ClockTrust: v1.ClockTrustReliable,
		Kind: v1.EventKindInventoryPatch, Host: v1.Host{Hostname: "trivm110.tri.local", IP: "172.16.50.110"},
		Attributes: map[string]string{
			"kernel_version": "4.18.0-test", "installed_packages": "523",
			"available_updates": "7", "reboot_required": "false", "update_check": "ok",
		},
	}
	batch := v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "inventory-batch", DeviceID: deviceID,
		PrevChainHash: "", Events: []v1.Event{patch},
	}
	hash, err := v1.ChainHash("", batch.Events)
	if err != nil {
		t.Fatal(err)
	}
	batch.BatchHash = hash
	if _, err := memory.AcceptBatch(ctx, deviceID, batch, now); err != nil {
		t.Fatal(err)
	}

	// Simulate retention or an explicit event-history purge.
	memory.events = nil
	memory.eventIDs = make(map[string]struct{})
	devices, err := memory.ListDevices(ctx)
	if err != nil || len(devices) != 1 {
		t.Fatalf("devices = %#v, %v", devices, err)
	}
	patchSnapshot := devices[0].Inventory["patch"]
	if patchSnapshot["kernel_version"] != "4.18.0-test" ||
		patchSnapshot["installed_packages"] != "523" ||
		patchSnapshot["reboot_required"] != "false" {
		t.Fatalf("current inventory snapshot = %#v", devices[0].Inventory)
	}
}
