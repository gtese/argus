package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func enrollRoleForGatewayTest(t *testing.T, repository *MemoryStore, suffix, role, hostname, ip string, now time.Time) Device {
	t.Helper()
	tokenHash := "token-" + suffix
	if err := repository.CreateEnrollmentToken(t.Context(), EnrollmentToken{
		TokenHash: tokenHash, Role: role, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	device, err := repository.EnrollDevice(t.Context(), tokenHash, Device{
		ID:       "0190f5be-6c00-7000-8000-0000000000" + suffix,
		Hostname: hostname, IP: ip, AgentVersion: "test", EnrolledAt: now,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	return device
}

func gatewayTestSummary(id, source, domain, action string, at time.Time) v1.GatewaySummary {
	duration := uint64(120)
	response := uint64(2048)
	return v1.GatewaySummary{
		ID: id, CollectedAt: at, SourceIP: source, DestinationDomain: domain,
		DestinationPort: 443, Protocol: "https", Action: action,
		PolicyLabel: "squid-ai", DurationMillis: &duration, ResponseBytes: &response,
	}
}

func gatewayTestBatch(t *testing.T, gatewayID, batchID, previous string, summaries []v1.GatewaySummary) v1.GatewayBatch {
	t.Helper()
	hash, err := v1.GatewayChainHash(previous, summaries)
	if err != nil {
		t.Fatal(err)
	}
	return v1.GatewayBatch{
		SchemaVersion: v1.GatewaySchemaVersion, BatchID: batchID, GatewayID: gatewayID,
		PrevChainHash: previous, BatchHash: hash, Signature: "c2lnbmF0dXJl", Summaries: summaries,
	}
}

func TestGatewayBatchStoreReplayConflictAndCorrelation(t *testing.T) {
	repository := NewMemoryStore()
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	gatewayDevice := enrollRoleForGatewayTest(t, repository, "01", DeviceRoleGateway, "squid-253", "172.16.10.253", now)
	sourceDevice := enrollRoleForGatewayTest(t, repository, "02", DeviceRoleAgent, "trivm135.tri.local", "172.16.50.135", now)
	firstBatch := gatewayTestBatch(t, gatewayDevice.ID,
		"0190f5be-6c00-7000-8000-000000000101", "",
		[]v1.GatewaySummary{
			gatewayTestSummary("0190f5be-6c00-7000-8000-000000000201", "172.16.50.135", "chatgpt.com", v1.GatewayActionAllowed, now),
			gatewayTestSummary("0190f5be-6c00-7000-8000-000000000202", "172.16.50.99", "api.example.com", v1.GatewayActionBlocked, now.Add(time.Second)),
		})
	result, err := repository.AcceptGatewayBatch(t.Context(), gatewayDevice.ID, firstBatch, now)
	if err != nil || result.Replayed || result.Inserted != 2 {
		t.Fatalf("first AcceptGatewayBatch = %#v, %v", result, err)
	}
	result, err = repository.AcceptGatewayBatch(t.Context(), gatewayDevice.ID, firstBatch, now.Add(time.Minute))
	if err != nil || !result.Replayed || result.Inserted != 0 {
		t.Fatalf("replayed AcceptGatewayBatch = %#v, %v", result, err)
	}
	conflict := gatewayTestBatch(t, gatewayDevice.ID, firstBatch.BatchID, "",
		[]v1.GatewaySummary{
			gatewayTestSummary("0190f5be-6c00-7000-8000-000000000203", "172.16.50.136", "different.example.com", v1.GatewayActionAllowed, now),
		})
	if _, err := repository.AcceptGatewayBatch(t.Context(), gatewayDevice.ID, conflict, now); !errors.Is(err, ErrBatchConflict) {
		t.Fatalf("conflicting batch error = %v, want ErrBatchConflict", err)
	}
	records, err := repository.ListGatewaySummaries(t.Context(), GatewaySummaryQuery{Limit: 10})
	if err != nil || len(records) != 2 {
		t.Fatalf("ListGatewaySummaries = %#v, %v", records, err)
	}
	var matched, unmatched *GatewaySummaryRecord
	for index := range records {
		switch records[index].ID {
		case "0190f5be-6c00-7000-8000-000000000201":
			matched = &records[index]
		case "0190f5be-6c00-7000-8000-000000000202":
			unmatched = &records[index]
		}
	}
	if matched == nil || matched.CorrelationState != GatewayCorrelationMatched ||
		matched.SourceDeviceID != sourceDevice.ID || matched.SourceHostname != sourceDevice.Hostname {
		t.Fatalf("matched record = %#v", matched)
	}
	if matched.ContentVisibility != GatewayContentVisibilityUnknown {
		t.Fatalf("content visibility = %q", matched.ContentVisibility)
	}
	if unmatched == nil || unmatched.CorrelationState != GatewayCorrelationUnmatched || unmatched.SourceDeviceID != "" {
		t.Fatalf("unmatched record = %#v", unmatched)
	}

	filtered, err := repository.ListGatewaySummaries(t.Context(), GatewaySummaryQuery{
		SourceDeviceID: sourceDevice.ID, Action: v1.GatewayActionAllowed, Domain: "chatgpt.com", Limit: 10,
	})
	if err != nil || len(filtered) != 1 || filtered[0].ID != matched.ID {
		t.Fatalf("filtered records = %#v, %v", filtered, err)
	}

	coverage, err := repository.GatewayCoverage(t.Context(), now.Add(time.Minute), 15*time.Minute)
	if err != nil || len(coverage.Gateways) != 1 || !coverage.Gateways[0].Online {
		t.Fatalf("coverage = %#v, %v", coverage, err)
	}
	if coverage.Totals.Summaries != 2 || coverage.Totals.Allowed != 1 || coverage.Totals.Blocked != 1 ||
		coverage.Totals.Matched != 1 || coverage.Totals.Unmatched != 1 ||
		coverage.Totals.ContentUnknown != 2 {
		t.Fatalf("coverage totals = %#v", coverage.Totals)
	}
	offline, err := repository.GatewayCoverage(t.Context(), now.Add(30*time.Minute), 15*time.Minute)
	if err != nil || offline.Gateways[0].Online {
		t.Fatalf("stale gateway unexpectedly online: %#v, %v", offline, err)
	}
	if _, err := repository.AcceptGatewayBatch(t.Context(), gatewayDevice.ID, firstBatch, now.Add(20*time.Minute)); err != nil {
		t.Fatal(err)
	}
	onlineAfterReplay, err := repository.GatewayCoverage(t.Context(), now.Add(21*time.Minute), 15*time.Minute)
	if err != nil || !onlineAfterReplay.Gateways[0].Online {
		t.Fatalf("replay did not refresh liveness: %#v, %v", onlineAfterReplay, err)
	}
}

func TestGatewayBatchStoreRejectsWrongRoleBadChainAndDuplicateSummary(t *testing.T) {
	repository := NewMemoryStore()
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	agent := enrollRoleForGatewayTest(t, repository, "11", DeviceRoleAgent, "agent", "172.16.50.135", now)
	gatewayDevice := enrollRoleForGatewayTest(t, repository, "12", DeviceRoleGateway, "gateway", "172.16.10.253", now)
	summary := gatewayTestSummary("0190f5be-6c00-7000-8000-000000000301", "172.16.50.135", "chatgpt.com", v1.GatewayActionAllowed, now)
	first := gatewayTestBatch(t, agent.ID, "0190f5be-6c00-7000-8000-000000000401", "", []v1.GatewaySummary{summary})
	if _, err := repository.AcceptGatewayBatch(t.Context(), agent.ID, first, now); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("agent role error = %v, want ErrInvalidRole", err)
	}
	badPrevious := gatewayTestBatch(t, gatewayDevice.ID, "0190f5be-6c00-7000-8000-000000000402",
		strings.Repeat("0", 64), []v1.GatewaySummary{summary})
	if _, err := repository.AcceptGatewayBatch(t.Context(), gatewayDevice.ID, badPrevious, now); !errors.Is(err, ErrChainMismatch) {
		t.Fatalf("bad previous error = %v, want ErrChainMismatch", err)
	}
	valid := gatewayTestBatch(t, gatewayDevice.ID, "0190f5be-6c00-7000-8000-000000000403", "", []v1.GatewaySummary{summary})
	if _, err := repository.AcceptGatewayBatch(t.Context(), gatewayDevice.ID, valid, now); err != nil {
		t.Fatal(err)
	}
	duplicate := gatewayTestBatch(t, gatewayDevice.ID, "0190f5be-6c00-7000-8000-000000000404", valid.BatchHash, []v1.GatewaySummary{summary})
	if _, err := repository.AcceptGatewayBatch(t.Context(), gatewayDevice.ID, duplicate, now); !errors.Is(err, ErrBatchConflict) {
		t.Fatalf("duplicate summary error = %v, want ErrBatchConflict", err)
	}
}

func TestGatewayBatchStoreMarksAmbiguousIP(t *testing.T) {
	repository := NewMemoryStore()
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	gatewayDevice := enrollRoleForGatewayTest(t, repository, "21", DeviceRoleGateway, "gateway", "172.16.10.253", now)
	_ = enrollRoleForGatewayTest(t, repository, "22", DeviceRoleAgent, "host-a", "172.16.50.135", now)
	_ = enrollRoleForGatewayTest(t, repository, "23", DeviceRoleAgent, "host-b", "172.16.50.135", now)
	summary := gatewayTestSummary("0190f5be-6c00-7000-8000-000000000501", "172.16.50.135", "chatgpt.com", v1.GatewayActionAllowed, now)
	batch := gatewayTestBatch(t, gatewayDevice.ID, "0190f5be-6c00-7000-8000-000000000601", "", []v1.GatewaySummary{summary})
	if _, err := repository.AcceptGatewayBatch(t.Context(), gatewayDevice.ID, batch, now); err != nil {
		t.Fatal(err)
	}
	records, err := repository.ListGatewaySummaries(t.Context(), GatewaySummaryQuery{Limit: 1})
	if err != nil || len(records) != 1 || records[0].CorrelationState != GatewayCorrelationAmbiguous || records[0].SourceDeviceID != "" {
		t.Fatalf("ambiguous records = %#v, %v", records, err)
	}
}
