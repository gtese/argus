package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func contentEvent(t *testing.T, sequence uint64, rule string) v1.Event {
	t.Helper()
	id, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	return v1.Event{
		ID: id, SchemaVersion: v1.SchemaVersion, DeviceID: "0190f5be-6c00-7000-8000-000000000010",
		Sequence: sequence, CollectedAt: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC),
		ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindContentMatch,
		Host:    v1.Host{Hostname: "trivm110", IP: "172.16.50.110"},
		Actor:   &v1.Actor{UID: 1001, EUID: 1001, Username: "alice"},
		Process: &v1.Process{PID: 42, PPID: 1, Executable: "/usr/bin/curl"},
		Flow: &v1.Flow{
			DestinationIP: "93.184.216.34", DestinationPort: 443, Protocol: "tcp",
			Domain: "example.com", DomainSource: "sni", DomainVisibility: v1.VisibilityKnown,
		},
		Content: &v1.ContentEvidence{
			Visibility: v1.VisibilityScanned, RuleIDs: []string{rule},
			ContentType: "private_key", MatchCount: 1,
			MaskedHash: "hmac-sha256:" + strings.Repeat("a", 16),
		},
		Attributes: map[string]string{"tool": "curl", "capture_adapter": "openssl_ssl_write"},
	}
}

func TestContentMatchRequiresServerExternalClassification(t *testing.T) {
	memory := NewMemoryStore()
	event := contentEvent(t, 1, "private-key-pem")
	if _, err := memory.CreateDestinationRule(context.Background(), DestinationRule{
		ID: "0190f5be-6c00-7000-8000-000000000098", RuleType: "cidr", Value: "172.16.0.0/16",
		Reason: "company", CreatedBy: "admin", CreatedAt: event.CollectedAt,
	}); err != nil {
		t.Fatal(err)
	}
	event.Flow.DestinationIP = "172.16.50.140"
	event.Flow.Domain = ""
	batch := v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "0190f5be-6c00-7000-8000-000000000021",
		DeviceID: event.DeviceID, Events: []v1.Event{event},
	}
	hash, err := v1.ChainHash("", batch.Events)
	if err != nil {
		t.Fatal(err)
	}
	batch.BatchHash = hash
	if _, err := memory.AcceptBatch(context.Background(), event.DeviceID, batch, event.CollectedAt.Add(time.Minute)); !errors.Is(err, ErrInvalidEvidence) {
		t.Fatalf("AcceptBatch() error = %v, want ErrInvalidEvidence", err)
	}
	alerts, err := memory.ListAlerts(context.Background(), "all", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 0 {
		t.Fatalf("internal content produced alerts: %+v", alerts)
	}
}

func TestContentMatchThroughProxyUsesObservedExternalDomain(t *testing.T) {
	memory := NewMemoryStore()
	if _, err := memory.CreateDestinationRule(context.Background(), DestinationRule{
		ID: "0190f5be-6c00-7000-8000-000000000099", RuleType: "cidr", Value: "172.16.0.0/16",
		Reason: "company", CreatedBy: "admin", CreatedAt: contentEvent(t, 1, "rule").CollectedAt,
	}); err != nil {
		t.Fatal(err)
	}
	event := contentEvent(t, 1, "private-key-pem")
	event.Flow.DestinationIP = "172.16.10.253"
	event.Flow.Domain = "example.com"
	event.Flow.ViaProxy = true
	batch := v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "0190f5be-6c00-7000-8000-000000000022",
		DeviceID: event.DeviceID, Events: []v1.Event{event},
	}
	hash, err := v1.ChainHash("", batch.Events)
	if err != nil {
		t.Fatal(err)
	}
	batch.BatchHash = hash
	if _, err := memory.AcceptBatch(context.Background(), event.DeviceID, batch, event.CollectedAt.Add(time.Minute)); err != nil {
		t.Fatalf("AcceptBatch() error = %v", err)
	}
	alerts, err := memory.ListAlerts(context.Background(), "open", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].DestinationDomain != "example.com" {
		t.Fatalf("proxied content alerts = %+v", alerts)
	}
}

func TestValidateContentMatchRejectsRawContentFields(t *testing.T) {
	event := contentEvent(t, 1, "private-key-pem")
	if err := ValidateContentMatch(event); err != nil {
		t.Fatalf("valid evidence rejected: %v", err)
	}
	badHash := event
	copyContent := *event.Content
	copyContent.MaskedHash = "-----BEGIN PRIVATE KEY-----"
	badHash.Content = &copyContent
	if err := ValidateContentMatch(badHash); err == nil {
		t.Fatal("plaintext-like masked_hash accepted")
	}
	badAttr := event
	badAttr.Attributes = map[string]string{"body": "raw secret"}
	if err := ValidateContentMatch(badAttr); err == nil {
		t.Fatal("raw content attribute accepted")
	}
	noFlow := event
	noFlow.Flow = nil
	if err := ValidateContentMatch(noFlow); err == nil {
		t.Fatal("content match without flow accepted")
	}
	withArgs := event
	process := *event.Process
	process.Args = []string{"curl", "-d", "raw-body"}
	withArgs.Process = &process
	if err := ValidateContentMatch(withArgs); err == nil {
		t.Fatal("content match with process arguments accepted")
	}
}

func TestContentMatchesCreateDeduplicatedAlertWithoutContentBody(t *testing.T) {
	memory := NewMemoryStore()
	first := contentEvent(t, 1, "private-key-pem")
	second := contentEvent(t, 2, "private-key-pem")
	batch := v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "0190f5be-6c00-7000-8000-000000000020",
		DeviceID: first.DeviceID, Events: []v1.Event{first, second},
	}
	hash, err := v1.ChainHash("", batch.Events)
	if err != nil {
		t.Fatal(err)
	}
	batch.BatchHash = hash
	result, err := memory.AcceptBatch(context.Background(), first.DeviceID, batch, first.CollectedAt.Add(time.Minute))
	if err != nil {
		t.Fatalf("AcceptBatch() error = %v", err)
	}
	if result.Inserted != 2 {
		t.Fatalf("Inserted = %d, want 2", result.Inserted)
	}
	alerts, err := memory.ListAlerts(context.Background(), "open", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].Kind != "content_match" || alerts[0].OccurrenceCount != 2 {
		t.Fatalf("alerts = %+v", alerts)
	}
	if alerts[0].Severity != "critical" || strings.Contains(alerts[0].Message, "BEGIN PRIVATE KEY") {
		t.Fatalf("unsafe or wrong-severity alert: %+v", alerts[0])
	}
}
