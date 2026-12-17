package httpapi

import (
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/store"
)

func enrollGatewayForTest(t *testing.T, env *testEnv, role, hostname, ip string) (string, *ecdsa.PrivateKey) {
	t.Helper()
	cookie := env.login(t)
	resp := perform(t, env.admin, http.MethodPost, "/api/v1/enrollment-tokens",
		map[string]any{"role": role, "label": hostname}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("token status = %d", resp.StatusCode)
	}
	var token struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&token); err != nil {
		t.Fatal(err)
	}
	key, csr := makeCSR(t)
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/enroll", map[string]any{
		"token": token.Token, "csr_pem": csr, "hostname": hostname, "ip": ip,
		"agent_version": "gateway-relay/test",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("gateway enroll status = %d", resp.StatusCode)
	}
	var enrolled struct {
		DeviceID string `json:"device_id"`
		Role     string `json:"role"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&enrolled); err != nil {
		t.Fatal(err)
	}
	if enrolled.Role != role {
		t.Fatalf("enrolled role = %q, want %q", enrolled.Role, role)
	}
	return enrolled.DeviceID, key
}

func signedGatewayBatchForTest(t *testing.T, gatewayID, batchID, previous string, summaries []v1.GatewaySummary, key *ecdsa.PrivateKey) v1.GatewayBatch {
	t.Helper()
	hash, err := v1.GatewayChainHash(previous, summaries)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := v1.BatchHashBytes(hash)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest)
	if err != nil {
		t.Fatal(err)
	}
	return v1.GatewayBatch{
		SchemaVersion: v1.GatewaySchemaVersion, BatchID: batchID, GatewayID: gatewayID,
		PrevChainHash: previous, BatchHash: hash,
		Signature: base64.StdEncoding.EncodeToString(signature), Summaries: summaries,
	}
}

func gatewayHeaders(deviceID string) map[string]string {
	return map[string]string{
		"X-Argus-Client-Verify": "SUCCESS",
		"X-Argus-Client-CN":     "CN=" + deviceID,
	}
}

func TestGatewayIngestRoleSignatureReplayAndCoverage(t *testing.T) {
	env := newTestEnv(t)
	gatewayID, key := enrollGatewayForTest(t, env, store.DeviceRoleGateway, "squid-253", "172.16.10.253")
	sourceID, _ := enrollGatewayForTest(t, env, store.DeviceRoleAgent, "trivm135.tri.local", "172.16.50.135")
	duration := uint64(250)
	responseBytes := uint64(8192)
	summaries := []v1.GatewaySummary{
		{
			ID: "0190f5be-6c00-7000-8000-000000001001", CollectedAt: env.now.Add(-time.Second),
			SourceIP: "172.16.50.135", DestinationDomain: "chatgpt.com", DestinationPort: 443,
			Protocol: "https", Action: v1.GatewayActionAllowed, PolicyLabel: "squid-ai",
			DurationMillis: &duration, ResponseBytes: &responseBytes,
		},
		{
			ID: "0190f5be-6c00-7000-8000-000000001002", CollectedAt: env.now,
			SourceIP: "172.16.50.99", DestinationDomain: "denied.example.com", DestinationPort: 443,
			Protocol: "https", Action: v1.GatewayActionBlocked, PolicyLabel: "squid-ai",
		},
	}
	batch := signedGatewayBatchForTest(t, gatewayID,
		"0190f5be-6c00-7000-8000-000000001101", "", summaries, key)
	resp := perform(t, env.agent, http.MethodPost, "/gateway/v1/summaries", batch, gatewayHeaders(gatewayID))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("gateway ingest status = %d", resp.StatusCode)
	}
	var accepted store.AcceptResult
	if err := json.NewDecoder(resp.Body).Decode(&accepted); err != nil {
		t.Fatal(err)
	}
	if accepted.Inserted != 2 || accepted.Replayed {
		t.Fatalf("accepted = %#v", accepted)
	}
	resp = perform(t, env.agent, http.MethodPost, "/gateway/v1/summaries", batch, gatewayHeaders(gatewayID))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("gateway replay status = %d", resp.StatusCode)
	}
	_ = json.NewDecoder(resp.Body).Decode(&accepted)
	if !accepted.Replayed || accepted.Inserted != 0 {
		t.Fatalf("replay = %#v", accepted)
	}

	cookie := env.login(t)
	resp = perform(t, env.admin, http.MethodGet,
		"/api/v1/gateway/summaries?source_device_id="+sourceID+"&action=allowed&domain=chatgpt.com",
		nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list status = %d", resp.StatusCode)
	}
	var listed struct {
		Summaries []store.GatewaySummaryRecord `json:"summaries"`
		Count     int                          `json:"count"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&listed); err != nil {
		t.Fatal(err)
	}
	if listed.Count != 1 || listed.Summaries[0].SourceDeviceID != sourceID ||
		listed.Summaries[0].CorrelationState != store.GatewayCorrelationMatched ||
		listed.Summaries[0].ContentVisibility != store.GatewayContentVisibilityUnknown {
		t.Fatalf("listed = %#v", listed)
	}
	resp = perform(t, env.admin, http.MethodGet, "/api/v1/gateway/coverage", nil,
		map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("coverage status = %d", resp.StatusCode)
	}
	var coverage store.GatewayCoverage
	if err := json.NewDecoder(resp.Body).Decode(&coverage); err != nil {
		t.Fatal(err)
	}
	if len(coverage.Gateways) != 1 || !coverage.Gateways[0].Online ||
		coverage.Totals.Summaries != 2 || coverage.Totals.Unmatched != 1 {
		t.Fatalf("coverage = %#v", coverage)
	}
}

func TestGatewayIngestRejectsAgentRoleBadSignatureAndRawTargets(t *testing.T) {
	env := newTestEnv(t)
	agentID, agentKey := enrollGatewayForTest(t, env, store.DeviceRoleAgent, "agent", "172.16.50.135")
	summaries := []v1.GatewaySummary{{
		ID: "0190f5be-6c00-7000-8000-000000002001", CollectedAt: env.now,
		SourceIP: "172.16.50.135", DestinationDomain: "chatgpt.com", DestinationPort: 443,
		Protocol: "https", Action: v1.GatewayActionAllowed,
	}}
	agentBatch := signedGatewayBatchForTest(t, agentID,
		"0190f5be-6c00-7000-8000-000000002101", "", summaries, agentKey)
	resp := perform(t, env.agent, http.MethodPost, "/gateway/v1/summaries", agentBatch, gatewayHeaders(agentID))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("agent role status = %d, want 403", resp.StatusCode)
	}

	gatewayID, key := enrollGatewayForTest(t, env, store.DeviceRoleGateway, "gateway", "172.16.10.253")
	batch := signedGatewayBatchForTest(t, gatewayID,
		"0190f5be-6c00-7000-8000-000000002102", "", summaries, key)
	batch.Signature = base64.StdEncoding.EncodeToString([]byte("not-a-valid-signature"))
	resp = perform(t, env.agent, http.MethodPost, "/gateway/v1/summaries", batch, gatewayHeaders(gatewayID))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad signature status = %d, want 401", resp.StatusCode)
	}
	mismatch := signedGatewayBatchForTest(t, gatewayID,
		"0190f5be-6c00-7000-8000-000000002103", "", summaries, key)
	resp = perform(t, env.agent, http.MethodPost, "/gateway/v1/summaries", mismatch, gatewayHeaders(agentID))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("identity mismatch status = %d, want 403", resp.StatusCode)
	}
	badTarget := summaries
	rawBatch := signedGatewayBatchForTest(t, gatewayID,
		"0190f5be-6c00-7000-8000-000000002104", "", badTarget, key)
	badTarget[0].ID = "0190f5be-6c00-7000-8000-000000002104"
	rawBatch.Summaries[0].DestinationDomain = "chatgpt.com/upload?token=sentinel-never-store"
	resp = perform(t, env.agent, http.MethodPost, "/gateway/v1/summaries", rawBatch, gatewayHeaders(gatewayID))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unsafe target status = %d, want 400", resp.StatusCode)
	}
	var raw strings.Builder
	_ = json.NewEncoder(&raw).Encode(rawBatch)
	if !strings.Contains(raw.String(), "sentinel-never-store") {
		t.Fatal("test input did not contain its sentinel")
	}
	cookie := env.login(t)
	resp = perform(t, env.admin, http.MethodGet, "/api/v1/gateway/summaries", nil,
		map[string]string{"Cookie": cookie})
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "sentinel-never-store") {
		t.Fatal("unsafe URL reached a stored API response")
	}
}

func TestGatewayHeartbeatRequiresGatewayRoleAndRefreshesLiveness(t *testing.T) {
	env := newTestEnv(t)
	gatewayID, _ := enrollGatewayForTest(t, env, store.DeviceRoleGateway, "squid-253", "172.16.10.253")
	agentID, _ := enrollGatewayForTest(t, env, store.DeviceRoleAgent, "server-135", "172.16.50.135")

	resp := perform(t, env.agent, http.MethodPost, "/gateway/v1/heartbeat", nil, gatewayHeaders(gatewayID))
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("gateway heartbeat status = %d, want 204", resp.StatusCode)
	}
	gateway, err := env.store.GetDevice(t.Context(), gatewayID)
	if err != nil || gateway.LastSeenAt == nil || !gateway.LastSeenAt.Equal(env.now) {
		t.Fatalf("gateway after heartbeat = %#v, %v", gateway, err)
	}
	resp = perform(t, env.agent, http.MethodPost, "/gateway/v1/heartbeat", nil, gatewayHeaders(agentID))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("agent heartbeat status = %d, want 403", resp.StatusCode)
	}
}
