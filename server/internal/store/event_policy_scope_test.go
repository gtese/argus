package store

import (
	"context"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func TestMemoryEventScopeSeparatesOperationalTelemetryFromSecurityAudit(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	memory := NewMemoryStore()
	deviceID := "0190f5be-6c00-7000-8000-000000000220"
	if err := memory.CreateEnrollmentToken(ctx, EnrollmentToken{
		TokenHash: "policy-token", Label: "test", CreatedBy: "admin", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := memory.EnrollDevice(ctx, "policy-token", Device{
		ID: deviceID, Hostname: "trivm134.tri.local", IP: "172.16.50.134",
		AgentVersion: "0.4.6", PublicKeyPEM: "key", CertificateFingerprint: "fp", EnrolledAt: now,
	}, now); err != nil {
		t.Fatal(err)
	}
	events := []v1.Event{
		{
			ID: "0190f5be-6c00-7001-8000-000000000221", SchemaVersion: v1.SchemaVersion,
			DeviceID: deviceID, Sequence: 1, CollectedAt: now, ClockTrust: v1.ClockTrustReliable,
			Kind: v1.EventKindProcessExec, Host: v1.Host{Hostname: "trivm134.tri.local", IP: "172.16.50.134"},
			Actor: &v1.Actor{UID: 0, Username: "root"},
			Process: &v1.Process{Executable: "/usr/bin/cat", Args: []string{"cat", "/proc/stat"},
				Cgroup: "/system.slice/argus-agent.service"},
		},
		{
			ID: "0190f5be-6c00-7001-8000-000000000222", SchemaVersion: v1.SchemaVersion,
			DeviceID: deviceID, Sequence: 2, CollectedAt: now.Add(time.Second), ClockTrust: v1.ClockTrustReliable,
			Kind: v1.EventKindProcessExec, Host: v1.Host{Hostname: "trivm134.tri.local", IP: "172.16.50.134"},
			Actor: &v1.Actor{UID: 1423602104, Username: "linyiyao"},
			Process: &v1.Process{Executable: "/usr/bin/scp", Args: []string{"scp", "source.tgz", "external:/tmp"},
				Cgroup: "/user.slice/user-1423602104.slice/session-12.scope"},
		},
	}
	batch := v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "policy-batch", DeviceID: deviceID, Events: events,
	}
	hash, err := v1.ChainHash("", events)
	if err != nil {
		t.Fatal(err)
	}
	batch.BatchHash = hash
	if _, err := memory.AcceptBatch(ctx, deviceID, batch, now); err != nil {
		t.Fatal(err)
	}
	security, _, err := memory.ListEventsPage(ctx, EventQuery{DeviceID: deviceID, Scope: "security", Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(security) != 1 || security[0].Event.ID != events[1].ID ||
		security[0].SecurityRelevance != "audit" || security[0].ActorType != "human" {
		t.Fatalf("security scope = %#v", security)
	}
	operations, _, err := memory.ListEventsPage(ctx, EventQuery{DeviceID: deviceID, Scope: "operations", Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(operations) != 1 || operations[0].Event.ID != events[0].ID ||
		operations[0].Origin != "argus-agent" || operations[0].ActorType != "service" {
		t.Fatalf("operations scope = %#v", operations)
	}
}
