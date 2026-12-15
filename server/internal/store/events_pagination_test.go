package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func TestMemoryListEventsPageFiltersKindAndPaginatesStably(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	deviceID := "0190f5be-6c00-7000-8000-000000000110"
	m := NewMemoryStore()
	if err := m.CreateEnrollmentToken(ctx, EnrollmentToken{TokenHash: "token", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.EnrollDevice(ctx, "token", Device{ID: deviceID, Hostname: "host", IP: "172.16.50.110", EnrolledAt: now}, now); err != nil {
		t.Fatal(err)
	}
	events := make([]v1.Event, 0, 8)
	for i := 0; i < 5; i++ {
		events = append(events, v1.Event{
			ID: fmt.Sprintf("0190f5be-6c00-7000-8000-%012d", 200+i), SchemaVersion: v1.SchemaVersion,
			DeviceID: deviceID, Sequence: uint64(len(events) + 1), CollectedAt: now.Add(time.Duration(i) * time.Second),
			ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindProcessExec,
			Host:    v1.Host{Hostname: "host", IP: "172.16.50.110"},
			Process: &v1.Process{PID: i + 1, Executable: "/usr/bin/true"},
		})
	}
	for i := 0; i < 3; i++ {
		events = append(events, v1.Event{
			ID: fmt.Sprintf("0190f5be-6c00-7000-8000-%012d", 100+i), SchemaVersion: v1.SchemaVersion,
			DeviceID: deviceID, Sequence: uint64(len(events) + 1),
			CollectedAt: now.Add(time.Duration(i+10) * time.Second),
			ClockTrust:  v1.ClockTrustReliable, Kind: v1.EventKindContentMatch,
			Host:    v1.Host{Hostname: "host", IP: "172.16.50.110"},
			Actor:   &v1.Actor{UID: 1000, EUID: 1000, Username: "alice"},
			Process: &v1.Process{PID: 50 + i, Executable: "/usr/bin/curl"},
			Flow:    &v1.Flow{DestinationIP: "8.8.8.8", DestinationPort: 443, Protocol: "tcp"},
			Content: &v1.ContentEvidence{Visibility: v1.VisibilityScanned, RuleIDs: []string{"secret.test"}, ContentType: "credential", MatchCount: 1, MaskedHash: "hmac-sha256:0123456789abcdef"},
		})
	}
	batch := batchFor(t, deviceID, "", "batch-page", events...)
	if result, err := m.AcceptBatch(ctx, deviceID, batch, now.Add(time.Minute)); err != nil || result.Inserted != len(events) {
		t.Fatalf("AcceptBatch = %#v, %v", result, err)
	}
	page1, hasMore, err := m.ListEventsPage(ctx, EventQuery{
		DeviceID: deviceID, Kind: string(v1.EventKindContentMatch), Limit: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(page1) != 2 || !hasMore {
		t.Fatalf("page1 len=%d hasMore=%v", len(page1), hasMore)
	}
	if page1[0].Event.ID != events[7].ID || page1[1].Event.ID != events[6].ID {
		t.Fatalf("page1 IDs = %s, %s", page1[0].Event.ID, page1[1].Event.ID)
	}
	for _, record := range page1 {
		if record.Event.Kind != v1.EventKindContentMatch {
			t.Fatalf("unexpected kind on filtered page: %s", record.Event.Kind)
		}
	}
	page2, hasMore, err := m.ListEventsPage(ctx, EventQuery{
		DeviceID: deviceID, Kind: string(v1.EventKindContentMatch), Limit: 2,
		BeforeAt: page1[1].Event.CollectedAt, BeforeID: page1[1].Event.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(page2) != 1 || hasMore || page2[0].Event.ID != events[5].ID {
		t.Fatalf("page2 = %#v, hasMore=%v", page2, hasMore)
	}

	// A newly collected process event must not displace the older content
	// finding or invalidate its cursor.
	extra := v1.Event{
		ID: "0190f5be-6c00-7000-8000-000000000999", SchemaVersion: v1.SchemaVersion,
		DeviceID: deviceID, Sequence: uint64(len(events) + 1), CollectedAt: now.Add(time.Hour),
		ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindProcessExec,
		Host:    v1.Host{Hostname: "host", IP: "172.16.50.110"},
		Process: &v1.Process{PID: 999, Executable: "/usr/bin/new"},
	}
	second := batchFor(t, deviceID, batch.BatchHash, "batch-page-2", extra)
	if _, err := m.AcceptBatch(ctx, deviceID, second, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	page2Again, hasMore, err := m.ListEventsPage(ctx, EventQuery{
		DeviceID: deviceID, Kind: string(v1.EventKindContentMatch), Limit: 2,
		BeforeAt: page1[1].Event.CollectedAt, BeforeID: page1[1].Event.ID,
	})
	if err != nil || len(page2Again) != 1 || hasMore || page2Again[0].Event.ID != events[5].ID {
		t.Fatalf("page2 after insert = %#v, hasMore=%v, err=%v", page2Again, hasMore, err)
	}
}
