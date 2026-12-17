package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func TestPostgresGatewaySummariesIntegration(t *testing.T) {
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
	_, _ = rand.Read(suffixBytes)
	suffix := hex.EncodeToString(suffixBytes)
	now := time.Now().UTC().Truncate(time.Second)
	adminName := "argus_gateway_" + suffix
	if err := repository.EnsureLocalAdmin(ctx, LocalAdmin{
		Username: adminName, PasswordHash: "$argon2id$v=19$m=65536$t=3,p=2$c2FsdA$aGFzaA",
	}); err != nil {
		t.Fatal(err)
	}
	tail := fmt.Sprintf("%012x", now.UnixNano())[:12]
	enroll := func(label, role, hostname, ip string, lastDigit byte) Device {
		t.Helper()
		tokenHash := "gateway-token-" + label + "-" + suffix
		if err := repository.CreateEnrollmentToken(ctx, EnrollmentToken{
			TokenHash: tokenHash, Label: label, Role: role, CreatedBy: adminName,
			ExpiresAt: now.Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
		deviceID := fmt.Sprintf("0190f5be-6c00-7000-8%03x-%s", lastDigit, tail)
		device, err := repository.EnrollDevice(ctx, tokenHash, Device{
			ID: deviceID, Hostname: hostname, IP: ip, AgentVersion: "integration",
			PublicKeyPEM: "test-key", CertificateFingerprint: "fingerprint", EnrolledAt: now,
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		if device.Role != role {
			t.Fatalf("enrolled role = %q, want %q", device.Role, role)
		}
		return device
	}
	gatewayDevice := enroll("gateway", DeviceRoleGateway, "squid-253-"+suffix, "172.16.10.253", 1)
	sourceDevice := enroll("source", DeviceRoleAgent, "source-"+suffix, "172.16.50.135", 2)
	duration := uint64(125)
	response := uint64(4096)
	summaries := []v1.GatewaySummary{
		{
			ID: fmt.Sprintf("0190f5be-6c00-7010-8000-%s", tail), CollectedAt: now,
			SourceIP: "172.16.50.135", DestinationDomain: "chatgpt.com", DestinationPort: 443,
			Protocol: "https", Action: v1.GatewayActionAllowed, PolicyLabel: "squid-ai",
			DurationMillis: &duration, ResponseBytes: &response,
		},
		{
			ID: fmt.Sprintf("0190f5be-6c00-7011-8000-%s", tail), CollectedAt: now.Add(time.Second),
			SourceIP: "172.16.50.99", DestinationDomain: "blocked.example.com", DestinationPort: 443,
			Protocol: "https", Action: v1.GatewayActionBlocked,
		},
	}
	hash, err := v1.GatewayChainHash("", summaries)
	if err != nil {
		t.Fatal(err)
	}
	batch := v1.GatewayBatch{
		SchemaVersion: v1.GatewaySchemaVersion,
		BatchID:       fmt.Sprintf("0190f5be-6c00-7020-8000-%s", tail),
		GatewayID:     gatewayDevice.ID, BatchHash: hash, Signature: "test-signature", Summaries: summaries,
	}
	result, err := repository.AcceptGatewayBatch(ctx, gatewayDevice.ID, batch, now.Add(2*time.Second))
	if err != nil || result.Inserted != 2 {
		t.Fatalf("AcceptGatewayBatch = %#v, %v", result, err)
	}
	result, err = repository.AcceptGatewayBatch(ctx, gatewayDevice.ID, batch, now.Add(3*time.Second))
	if err != nil || !result.Replayed {
		t.Fatalf("replayed AcceptGatewayBatch = %#v, %v", result, err)
	}
	records, err := repository.ListGatewaySummaries(ctx, GatewaySummaryQuery{
		SourceDeviceID: sourceDevice.ID, Action: v1.GatewayActionAllowed,
		Domain: "chatgpt.com", Limit: 10,
	})
	if err != nil || len(records) != 1 {
		t.Fatalf("ListGatewaySummaries = %#v, %v", records, err)
	}
	if records[0].CorrelationState != GatewayCorrelationMatched ||
		records[0].SourceHostname != sourceDevice.Hostname ||
		records[0].ContentVisibility != GatewayContentVisibilityUnknown {
		t.Fatalf("matched record = %#v", records[0])
	}
	coverage, err := repository.GatewayCoverage(ctx, now.Add(3*time.Second), 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, gateway := range coverage.Gateways {
		if gateway.ID == gatewayDevice.ID {
			found = true
			if !gateway.Online || gateway.Counts.Summaries != 2 || gateway.Counts.Matched != 1 {
				t.Fatalf("gateway coverage = %#v", gateway)
			}
		}
	}
	if !found {
		t.Fatal("enrolled gateway missing from coverage")
	}
	var agentRoleBatch v1.GatewayBatch
	agentBatchID := fmt.Sprintf("0190f5be-6c00-7021-8000-%s", tail)
	agentHash, err := v1.GatewayChainHash(hash, []v1.GatewaySummary{{
		ID: fmt.Sprintf("0190f5be-6c00-7012-8000-%s", tail), CollectedAt: now.Add(2 * time.Second),
		SourceIP: "172.16.50.135", DestinationDomain: "example.com", DestinationPort: 443,
		Protocol: "https", Action: v1.GatewayActionAllowed,
	}})
	if err != nil {
		t.Fatal(err)
	}
	agentRoleBatch = v1.GatewayBatch{
		SchemaVersion: v1.GatewaySchemaVersion, BatchID: agentBatchID, GatewayID: sourceDevice.ID,
		PrevChainHash: hash, BatchHash: agentHash, Signature: "test-signature",
		Summaries: []v1.GatewaySummary{{
			ID: fmt.Sprintf("0190f5be-6c00-7012-8000-%s", tail), CollectedAt: now.Add(2 * time.Second),
			SourceIP: "172.16.50.135", DestinationDomain: "example.com", DestinationPort: 443,
			Protocol: "https", Action: v1.GatewayActionAllowed,
		}},
	}
	if _, err := repository.AcceptGatewayBatch(ctx, sourceDevice.ID, agentRoleBatch, now); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("agent role error = %v, want ErrInvalidRole", err)
	}
}
