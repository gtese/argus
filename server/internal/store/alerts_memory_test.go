package store

import (
	"context"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func networkEvent(deviceID string, sequence uint64, id, ip, domain string, at time.Time) v1.Event {
	return v1.Event{
		ID: id, SchemaVersion: v1.SchemaVersion, DeviceID: deviceID, Sequence: sequence,
		CollectedAt: at, ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindNetworkConnect,
		Host:    v1.Host{Hostname: "host", IP: "172.16.50.135"},
		Actor:   &v1.Actor{Username: "alice", UID: 1000, EUID: 1000},
		Process: &v1.Process{PID: 7, PPID: 1, Executable: "/usr/bin/curl"},
		Flow:    &v1.Flow{DestinationIP: ip, DestinationPort: 443, Protocol: "tcp", Domain: domain},
	}
}

func batchFor(t *testing.T, deviceID, prev, batchID string, events ...v1.Event) v1.Batch {
	t.Helper()
	hash, err := v1.ChainHash(prev, events)
	if err != nil {
		t.Fatal(err)
	}
	return v1.Batch{SchemaVersion: v1.SchemaVersion, BatchID: batchID, DeviceID: deviceID, PrevChainHash: prev, BatchHash: hash, Events: events}
}

func TestMemoryDestinationRulesAndAlertDedupe(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	m := NewMemoryStore()
	if _, err := m.CreateDestinationRule(ctx, DestinationRule{RuleType: "cidr", Value: "172.16.0.0/16", Reason: "internal", CreatedBy: "admin"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateDestinationRule(ctx, DestinationRule{RuleType: "domain", Value: "*.openai.com", Reason: "approved", CreatedBy: "admin"}); err != nil {
		t.Fatal(err)
	}
	deviceID := "0190f5be-6c00-7000-8000-000000000010"
	if err := m.CreateEnrollmentToken(ctx, EnrollmentToken{TokenHash: "token", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.EnrollDevice(ctx, "token", Device{ID: deviceID, Hostname: "host", IP: "172.16.50.135", EnrolledAt: now}, now); err != nil {
		t.Fatal(err)
	}
	internal1 := networkEvent(deviceID, 1, "0190f5be-6c00-7000-8000-000000000101", "172.16.10.9", "external.example", now)
	internal2 := networkEvent(deviceID, 2, "0190f5be-6c00-7000-8000-000000000102", "1.1.1.1", "api.openai.com", now)
	external1 := networkEvent(deviceID, 3, "0190f5be-6c00-7000-8000-000000000103", "8.8.8.8", "", now)
	external2 := networkEvent(deviceID, 4, "0190f5be-6c00-7000-8000-000000000104", "8.8.8.8", "", now.Add(time.Minute))
	b1 := batchFor(t, deviceID, "", "batch-1", internal1, internal2, external1, external2)
	if result, err := m.AcceptBatch(ctx, deviceID, b1, now); err != nil || result.Inserted != 4 {
		t.Fatalf("AcceptBatch = %#v, %v", result, err)
	}
	rawEvents := make([]v1.Event, 0, 4)
	for _, record := range m.events[:4] {
		rawEvents = append(rawEvents, record.Event)
	}
	recomputed, err := v1.ChainHash("", rawEvents)
	if err != nil || recomputed != b1.BatchHash {
		t.Fatalf("stored raw events no longer match signed chain: got %s want %s err=%v", recomputed, b1.BatchHash, err)
	}
	alerts, err := m.ListAlerts(ctx, "open", 10)
	if err != nil || len(alerts) != 1 || alerts[0].OccurrenceCount != 2 {
		t.Fatalf("ListAlerts = %#v, %v", alerts, err)
	}
	events, _ := m.ListEvents(ctx, deviceID, 10)
	decisions := map[string]string{}
	for _, record := range events {
		decisions[record.Event.ID] = record.Event.Flow.WhitelistDecision
	}
	if decisions[internal1.ID] != "internal" || decisions[internal2.ID] != "internal" || decisions[external1.ID] != "external" {
		t.Fatalf("decisions = %#v", decisions)
	}
	acked, err := m.AcknowledgeAlert(ctx, alerts[0].ID, "admin", "reviewing", now.Add(2*time.Minute))
	if err != nil || acked.Status != "acknowledged" {
		t.Fatalf("AcknowledgeAlert = %#v, %v", acked, err)
	}
	external3 := networkEvent(deviceID, 5, "0190f5be-6c00-7000-8000-000000000105", "8.8.8.8", "", now.Add(8*time.Minute))
	b2 := batchFor(t, deviceID, b1.BatchHash, "batch-2", external3)
	if _, err := m.AcceptBatch(ctx, deviceID, b2, now.Add(8*time.Minute)); err != nil {
		t.Fatal(err)
	}
	openAlerts, err := m.ListAlerts(ctx, "open", 10)
	if err != nil || len(openAlerts) != 1 || openAlerts[0].ID == alerts[0].ID || openAlerts[0].OccurrenceCount != 1 {
		t.Fatalf("alerts outside five-minute window = %#v, %v", openAlerts, err)
	}
	closed, err := m.CloseAlert(ctx, alerts[0].ID, "admin", "resolved", now.Add(9*time.Minute))
	if err != nil || closed.Status != "closed" {
		t.Fatalf("CloseAlert = %#v, %v", closed, err)
	}
	if _, err := m.AcknowledgeAlert(ctx, alerts[0].ID, "admin", "", now); err != ErrInvalidTransition {
		t.Fatalf("closed acknowledge error = %v", err)
	}
}

func TestMemoryAlertsUseCollectedTimeForDelayedUploads(t *testing.T) {
	ctx := context.Background()
	received := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	m := NewMemoryStore()
	deviceID := "0190f5be-6c00-7000-8000-000000000020"
	_ = m.CreateEnrollmentToken(ctx, EnrollmentToken{TokenHash: "token-delayed", ExpiresAt: received.Add(time.Hour)})
	if _, err := m.EnrollDevice(ctx, "token-delayed", Device{ID: deviceID, Hostname: "host", IP: "172.16.50.135", EnrolledAt: received}, received); err != nil {
		t.Fatal(err)
	}
	first := networkEvent(deviceID, 1, "0190f5be-6c00-7000-8000-000000000201", "8.8.8.8", "", received.Add(-30*time.Minute))
	second := networkEvent(deviceID, 2, "0190f5be-6c00-7000-8000-000000000202", "8.8.8.8", "", received.Add(-20*time.Minute))
	batch := batchFor(t, deviceID, "", "delayed-batch", first, second)
	if _, err := m.AcceptBatch(ctx, deviceID, batch, received); err != nil {
		t.Fatal(err)
	}
	alerts, err := m.ListAlerts(ctx, "open", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 2 {
		t.Fatalf("alerts = %d, want 2 separated by collected_at", len(alerts))
	}
	if alerts[0].OccurrenceCount != 1 || alerts[1].OccurrenceCount != 1 {
		t.Fatalf("delayed occurrences = %d, %d", alerts[0].OccurrenceCount, alerts[1].OccurrenceCount)
	}
}

func TestMemoryListAlertsOrdersByMostRecentOccurrence(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	m := NewMemoryStore()
	deviceID := "0190f5be-6c00-7000-8000-000000000030"
	_ = m.CreateEnrollmentToken(ctx, EnrollmentToken{TokenHash: "token-order", ExpiresAt: now.Add(time.Hour)})
	if _, err := m.EnrollDevice(ctx, "token-order", Device{ID: deviceID, Hostname: "host", IP: "172.16.50.135", EnrolledAt: now}, now); err != nil {
		t.Fatal(err)
	}
	a1 := networkEvent(deviceID, 1, "0190f5be-6c00-7000-8000-000000000301", "8.8.8.8", "", now)
	b1 := networkEvent(deviceID, 2, "0190f5be-6c00-7000-8000-000000000302", "1.1.1.1", "", now.Add(2*time.Minute))
	a2 := networkEvent(deviceID, 3, "0190f5be-6c00-7000-8000-000000000303", "8.8.8.8", "", now.Add(3*time.Minute))
	batch := batchFor(t, deviceID, "", "order-batch", a1, b1, a2)
	if _, err := m.AcceptBatch(ctx, deviceID, batch, now.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	alerts, err := m.ListAlerts(ctx, "open", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 2 || alerts[0].DestinationIP != "8.8.8.8" || alerts[0].OccurrenceCount != 2 {
		t.Fatalf("ordered alerts = %#v", alerts)
	}
}
