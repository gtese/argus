package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func TestValidateExecutablePath(t *testing.T) {
	valid := []string{"/usr/sbin/chronyd", "/opt/argus agent/agent", "/usr/libexec/platform-python3.6"}
	for _, candidate := range valid {
		got, err := ValidateExecutablePath(candidate)
		if err != nil || got != candidate {
			t.Errorf("ValidateExecutablePath(%q) = %q, %v", candidate, got, err)
		}
	}
	invalid := []string{
		"", "chronyd", "usr/sbin/chronyd", " ", "/", "/usr/sbin/*", "/usr/sbin/chronyd?",
		"/usr/sbin/[c]hronyd", "/usr/sbin/../bin/curl", "/usr/sbin/./chronyd",
		"/usr/sbin//chronyd", "/usr/sbin/chronyd/", "/usr/sbin/chronyd ",
		" /usr/sbin/chronyd", "/usr/sbin/chron\x00yd", "/usr/sbin/chron\nyd",
		"/usr/sbin/chron\x7fyd", "/" + strings.Repeat("a", 4096),
	}
	for _, candidate := range invalid {
		if got, err := ValidateExecutablePath(candidate); err == nil {
			t.Errorf("ValidateExecutablePath(%q) = %q, want error", candidate, got)
		}
	}
}

func TestMemoryProcessWhitelistCRUD(t *testing.T) {
	ctx := context.Background()
	memory := NewMemoryStore()
	entries, err := memory.ListProcessWhitelist(ctx)
	if err != nil || len(entries) != 1 {
		t.Fatalf("default whitelist = %#v, %v", entries, err)
	}
	if entries[0].ID != DefaultProcessWhitelistID || entries[0].Executable != "/usr/sbin/chronyd" || !entries[0].Enabled {
		t.Fatalf("default whitelist entry = %#v", entries[0])
	}

	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	created, err := memory.CreateProcessWhitelist(ctx, ProcessWhitelistEntry{
		Executable: "/usr/sbin/dnsmasq", Label: "  DNS forwarder  ", Reason: "  required by host service  ",
		Enabled: true, CreatedBy: "admin", CreatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.ID == "" || created.Label != "DNS forwarder" || created.Reason != "required by host service" {
		t.Fatalf("created entry = %#v", created)
	}
	if _, err := memory.CreateProcessWhitelist(ctx, ProcessWhitelistEntry{
		Executable: "/usr/sbin/dnsmasq", Reason: "duplicate", Enabled: true, CreatedBy: "admin", CreatedAt: now,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate error = %v, want ErrConflict", err)
	}
	if _, err := memory.CreateProcessWhitelist(ctx, ProcessWhitelistEntry{
		Executable: "/usr/sbin/disabled", Reason: "disabled", Enabled: false, CreatedBy: "admin", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := memory.CreateProcessWhitelist(ctx, ProcessWhitelistEntry{
		Executable: "relative", Reason: "invalid", Enabled: true, CreatedBy: "admin", CreatedAt: now,
	}); err == nil {
		t.Fatal("invalid executable accepted")
	}
	if _, err := memory.CreateProcessWhitelist(ctx, ProcessWhitelistEntry{
		Executable: "/usr/sbin/empty-reason", Reason: " ", Enabled: true, CreatedBy: "admin", CreatedAt: now,
	}); err == nil {
		t.Fatal("empty reason accepted")
	}
	if _, err := memory.CreateProcessWhitelist(ctx, ProcessWhitelistEntry{
		Executable: "/usr/sbin/long-label", Label: strings.Repeat("a", 201),
		Reason: "label bound", Enabled: true, CreatedBy: "admin", CreatedAt: now,
	}); err == nil {
		t.Fatal("oversized label accepted")
	}
	if _, err := memory.CreateProcessWhitelist(ctx, ProcessWhitelistEntry{
		Executable: "/usr/sbin/long-reason", Reason: strings.Repeat("a", 501),
		Enabled: true, CreatedBy: "admin", CreatedAt: now,
	}); err == nil {
		t.Fatal("oversized reason accepted")
	}
	if _, err := memory.CreateProcessWhitelist(ctx, ProcessWhitelistEntry{
		ID: DefaultProcessWhitelistID, Executable: "/usr/sbin/different-id",
		Reason: "duplicate id", Enabled: true, CreatedBy: "admin", CreatedAt: now,
	}); err != ErrConflict {
		t.Fatalf("duplicate id error = %v, want ErrConflict", err)
	}
	if _, err := memory.DeleteProcessWhitelist(ctx, created.ID, "admin", " ", now); err == nil {
		t.Fatal("delete without reason accepted")
	}
	result, err := memory.DeleteProcessWhitelist(ctx, created.ID, "admin", " no longer required ", now)
	if err != nil {
		t.Fatal(err)
	}
	if result.Entry.ID != created.ID || result.DeleteReason != "no longer required" {
		t.Fatalf("delete result = %#v", result)
	}
	if _, err := memory.DeleteProcessWhitelist(ctx, created.ID, "admin", "again", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete error = %v, want ErrNotFound", err)
	}
	entries, err = memory.ListProcessWhitelist(ctx)
	if err != nil || len(entries) != 2 {
		t.Fatalf("remaining whitelist = %#v, %v", entries, err)
	}
	set := ProcessWhitelistSet(entries)
	if _, ok := set["/usr/sbin/disabled"]; ok {
		t.Fatal("disabled whitelist entry entered active set")
	}
	if _, ok := set["/usr/sbin/chronyd"]; !ok {
		t.Fatal("default whitelist entry missing from active set")
	}
}

func enrollWhitelistTestDevice(t *testing.T, memory *MemoryStore, now time.Time) string {
	t.Helper()
	deviceID := "0190f5be-6c00-7200-8000-000000000001"
	if err := memory.CreateEnrollmentToken(t.Context(), EnrollmentToken{
		TokenHash: "whitelist-token", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := memory.EnrollDevice(t.Context(), "whitelist-token", Device{
		ID: deviceID, Hostname: "whitelist-host", IP: "172.16.50.135",
		EnrolledAt: now,
	}, now); err != nil {
		t.Fatal(err)
	}
	return deviceID
}

func whitelistNetworkEvent(deviceID string, sequence uint64, id, executable, destination string, at time.Time) v1.Event {
	return v1.Event{
		ID: id, SchemaVersion: v1.SchemaVersion, DeviceID: deviceID, Sequence: sequence,
		CollectedAt: at, ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindNetworkConnect,
		Host:    v1.Host{Hostname: "whitelist-host", IP: "172.16.50.135"},
		Actor:   &v1.Actor{UID: 1000, EUID: 1000, Username: "alice"},
		Process: &v1.Process{PID: 41, PPID: 1, Executable: executable},
		Flow: &v1.Flow{
			SourceIP: "172.16.50.135", DestinationIP: destination, DestinationPort: 443,
			Protocol: "tcp", DomainVisibility: v1.VisibilityNone,
		},
	}
}

func acceptWhitelistBatch(t *testing.T, memory *MemoryStore, deviceID, previous string, event v1.Event, receivedAt time.Time) string {
	t.Helper()
	batch := batchFor(t, deviceID, previous, event.ID+"-batch", event)
	if _, err := memory.AcceptBatch(t.Context(), deviceID, batch, receivedAt); err != nil {
		t.Fatal(err)
	}
	return batch.BatchHash
}

func TestMemoryProcessWhitelistSuppressionScopeAndExactMatch(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	memory := NewMemoryStore()
	deviceID := enrollWhitelistTestDevice(t, memory, now)

	chronyd := whitelistNetworkEvent(deviceID, 1, "0190f5be-6c00-7200-8000-000000000101",
		"/usr/sbin/chronyd", "203.0.113.10", now)
	prev := acceptWhitelistBatch(t, memory, deviceID, "", chronyd, now)

	// A different executable name and a non-canonical path are not exact matches.
	notExact := whitelistNetworkEvent(deviceID, 2, "0190f5be-6c00-7200-8000-000000000102",
		"/usr/sbin/chronyd-helper", "203.0.113.11", now.Add(time.Second))
	prev = acceptWhitelistBatch(t, memory, deviceID, prev, notExact, now.Add(time.Second))

	// Decorative path traversal must never normalize into a whitelist match.
	nonCanonical := whitelistNetworkEvent(deviceID, 3, "0190f5be-6c00-7200-8000-000000000103",
		"/usr/sbin/../sbin/chronyd", "203.0.113.12", now.Add(2*time.Second))
	prev = acceptWhitelistBatch(t, memory, deviceID, prev, nonCanonical, now.Add(2*time.Second))

	content := contentEvent(t, 4, "private-key-pem")
	content.ID = "0190f5be-6c00-7200-8000-000000000104"
	content.DeviceID = deviceID
	content.CollectedAt = now.Add(3 * time.Second)
	content.Process.Executable = "/usr/sbin/chronyd"
	prev = acceptWhitelistBatch(t, memory, deviceID, prev, content, now.Add(3*time.Second))

	if _, err := memory.CreateProcessWhitelist(ctx, ProcessWhitelistEntry{
		Executable: "/usr/sbin/dnsmasq", Label: "disabled by policy", Reason: "test",
		Enabled: false, CreatedBy: "admin", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	disabled := whitelistNetworkEvent(deviceID, 5, "0190f5be-6c00-7200-8000-000000000105",
		"/usr/sbin/dnsmasq", "203.0.113.13", now.Add(4*time.Second))
	_ = acceptWhitelistBatch(t, memory, deviceID, prev, disabled, now.Add(4*time.Second))

	alerts, err := memory.ListAlerts(ctx, "all", 20)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, alert := range alerts {
		kinds[alert.Kind]++
	}
	if kinds["external_destination"] != 3 {
		t.Fatalf("external alert kinds = %#v, want three non-whitelisted/disabled alerts", kinds)
	}
	if kinds["content_match"] != 1 {
		t.Fatalf("content alert kinds = %#v, content match was suppressed", kinds)
	}
	for _, alert := range alerts {
		if alert.Kind == "external_destination" && alert.Process == "/usr/sbin/chronyd" {
			t.Fatalf("chronyd external alert was not suppressed: %#v", alert)
		}
	}

	events, _, err := memory.ListEventsPage(ctx, EventQuery{DeviceID: deviceID, Limit: 20})
	if err != nil || len(events) != 5 {
		t.Fatalf("stored raw events = %d, err=%v", len(events), err)
	}
	foundChronyd := false
	for _, record := range events {
		if record.Event.ID == chronyd.ID {
			foundChronyd = true
		}
	}
	if !foundChronyd {
		t.Fatal("suppressed chronyd network event was not retained")
	}
}

func TestMemoryHeartbeatIsInternalAndUpdatesDevicePresence(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	memory := NewMemoryStore()
	deviceID := enrollWhitelistTestDevice(t, memory, now)
	receivedAt := now.Add(5 * time.Second)
	heartbeat := v1.Event{
		ID: "0190f5be-6c00-7200-8000-000000000201", SchemaVersion: v1.SchemaVersion,
		DeviceID: deviceID, Sequence: 1, CollectedAt: now, ClockTrust: v1.ClockTrustReliable,
		Kind: v1.EventKindClientHeartbeat,
		Host: v1.Host{Hostname: "whitelist-host", IP: "172.16.50.135"},
	}
	acceptWhitelistBatch(t, memory, deviceID, "", heartbeat, receivedAt)

	device, err := memory.GetDevice(ctx, deviceID)
	if err != nil || device.LastSeenAt == nil || !device.LastSeenAt.Equal(receivedAt) {
		t.Fatalf("device presence after heartbeat = %#v, %v", device, err)
	}
	normal, _, err := memory.ListEventsPage(ctx, EventQuery{
		DeviceID: deviceID, Kind: string(v1.EventKindClientHeartbeat), Limit: 10,
	})
	if err != nil || len(normal) != 0 {
		t.Fatalf("normal event listing exposed heartbeat: %#v, err=%v", normal, err)
	}
	internal, _, err := memory.ListEventsPage(ctx, EventQuery{
		DeviceID: deviceID, Kind: string(v1.EventKindClientHeartbeat),
		Limit: 10, IncludeInternal: true,
	})
	if err != nil || len(internal) != 1 || internal[0].Event.ID != heartbeat.ID || !internal[0].Internal {
		t.Fatalf("internal heartbeat telemetry = %#v, err=%v", internal, err)
	}
}
