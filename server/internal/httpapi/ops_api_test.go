package httpapi

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gtese/argus/server/internal/delivery"
	"github.com/gtese/argus/server/internal/discovery"
	"github.com/gtese/argus/server/internal/store"
	"github.com/gtese/argus/server/internal/vault"
)

type recordingDeployer struct {
	mu       sync.Mutex
	captured []byte
	err      error
}

type auditFailingStore struct {
	store.Store
}

func (auditFailingStore) WriteAudit(context.Context, store.AuditRecord) error {
	return errors.New("audit storage unavailable")
}

func (d *recordingDeployer) Deploy(_ context.Context, _ store.DeploymentJob, credential delivery.Credential, _ string) (string, error) {
	d.mu.Lock()
	d.captured = append([]byte(nil), credential.Secret...)
	d.mu.Unlock()
	if d.err != nil {
		return "", d.err
	}
	return "11111111-1111-4111-8111-111111111111", nil
}

func newOpsTestEnv(t *testing.T) (*testEnv, *store.MemoryOps, *recordingDeployer) {
	t.Helper()
	env := newTestEnv(t)
	ops := store.NewMemoryOps()
	scanner, err := discovery.New(discovery.Config{
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("172.16.50.0/24")},
		Excluded: map[netip.Addr]struct{}{
			netip.MustParseAddr("172.16.50.110"): {},
		},
		PlatformIP: netip.MustParseAddr("172.16.50.110"),
	})
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(hex.EncodeToString(bytes.Repeat([]byte{0x51}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	deployer := &recordingDeployer{}
	env.service.Ops = ops
	env.service.Scanner = scanner
	env.service.Vault = v
	env.service.Deployer = deployer
	env.admin = NewAdminHandler(env.service)
	return env, ops, deployer
}

func seedScannedHost(t *testing.T, ops *store.MemoryOps) (host, fingerprint string) {
	t.Helper()
	host = "172.16.50.135"
	fingerprint = "SHA256:test-confirmed-host-key"
	runID, _ := store.NewID()
	now := time.Now().UTC()
	if err := ops.CreateScanRun(context.Background(), store.ScanRun{
		ID: runID, ScopeCIDR: "172.16.50.0/24", Status: "succeeded", RequestedBy: "admin", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ops.AddScanHost(context.Background(), store.ScanHost{
		RunID: runID, Address: host, Reachable: true, OpenPorts: []int{22}, SSHOpen: true,
		SSHHostKeyAlgorithm: "ssh-ed25519", SSHHostKeyFingerprint: fingerprint,
		SSHHostKeyPublic: "public-key", ObservedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	return host, fingerprint
}

func TestDeploymentSavesEncryptedCredentialAndNeverReturnsSecret(t *testing.T) {
	env, ops, deployer := newOpsTestEnv(t)
	cookie := env.login(t)
	host, fingerprint := seedScannedHost(t, ops)
	secret := "Temporary-Super-Secret-2026"

	resp := perform(t, env.admin, http.MethodPost, "/api/v1/deployments", map[string]any{
		"host": host, "port": 22, "username": "deploy",
		"auth_type": "password", "password": secret,
		"sudo_mode": "same_password", "host_key_fingerprint": fingerprint,
		"confirm_host_key": true, "save_credential": true, "label": "lab-135",
	}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("create deployment status = %d", resp.StatusCode)
	}
	var job store.DeploymentJob
	if err := json.NewDecoder(resp.Body).Decode(&job); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp = perform(t, env.admin, http.MethodGet, "/api/v1/deployments/"+job.ID, nil, map[string]string{"Cookie": cookie})
		if err := json.NewDecoder(resp.Body).Decode(&job); err != nil {
			t.Fatal(err)
		}
		if job.Status == "succeeded" || job.Status == "failed" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if job.Status != "succeeded" {
		t.Fatalf("deployment = %#v", job)
	}
	deployer.mu.Lock()
	captured := string(deployer.captured)
	deployer.mu.Unlock()
	if captured != secret {
		t.Fatal("deployer did not receive the requested credential")
	}

	resp = perform(t, env.admin, http.MethodGet, "/api/v1/credentials", nil, map[string]string{"Cookie": cookie})
	var raw bytes.Buffer
	if _, err := raw.ReadFrom(resp.Body); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw.String(), secret) {
		t.Fatal("credential list leaked plaintext secret")
	}
	var listed struct {
		Credentials []store.SavedCredential `json:"credentials"`
	}
	if err := json.Unmarshal(raw.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Credentials) != 1 || len(listed.Credentials[0].SecretCiphertext) != 0 {
		t.Fatalf("credentials = %#v", listed.Credentials)
	}
	credentialID := listed.Credentials[0].ID
	saved, err := ops.GetCredential(context.Background(), credentialID)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := env.service.Vault.Decrypt(credentialID, saved.SecretCiphertext, saved.SecretNonce)
	if err != nil || string(plaintext) != secret {
		t.Fatalf("stored credential did not decrypt correctly: %v", err)
	}
	resp = perform(t, env.admin, http.MethodDelete, "/api/v1/credentials/"+credentialID, map[string]string{"reason": "pilot credential retired"}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete credential status = %d", resp.StatusCode)
	}
}

func TestDeploymentCredentialDeleteRequiresReason(t *testing.T) {
	env, ops, _ := newOpsTestEnv(t)
	cookie := env.login(t)
	if err := ops.CreateCredential(context.Background(), store.SavedCredential{
		ID: "11111111-1111-4111-8111-111111111111", Label: "lab", Host: "172.16.50.135", Port: 22,
		Username: "deploy", AuthType: "password", SudoMode: "nopasswd", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	resp := perform(t, env.admin, http.MethodDelete, "/api/v1/credentials/11111111-1111-4111-8111-111111111111", nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("delete without reason status = %d", resp.StatusCode)
	}
}

func TestDeploymentRequiresConfirmedMatchingHostKey(t *testing.T) {
	env, ops, _ := newOpsTestEnv(t)
	cookie := env.login(t)
	host, _ := seedScannedHost(t, ops)
	resp := perform(t, env.admin, http.MethodPost, "/api/v1/deployments", map[string]any{
		"host": host, "port": 22, "username": "deploy",
		"auth_type": "password", "password": "secret-value",
		"sudo_mode": "same_password", "host_key_fingerprint": "SHA256:not-from-scan",
		"confirm_host_key": true, "save_credential": false,
	}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("mismatched host key status = %d", resp.StatusCode)
	}
}

func TestDeploymentRequiresExplicitConfirmationToReuseCredentialOnAnotherHost(t *testing.T) {
	env, ops, deployer := newOpsTestEnv(t)
	cookie := env.login(t)
	host, fingerprint := seedScannedHost(t, ops)
	secret := []byte("reusable-secret-value")
	credentialID := "0190f5be-6c00-7000-8000-000000000205"
	ciphertext, nonce, err := env.service.Vault.Encrypt(credentialID, secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := ops.CreateCredential(context.Background(), store.SavedCredential{
		ID: credentialID, Label: "linyiyao", Host: "172.16.50.132", Port: 22,
		Username: "linyiyao", AuthType: "password", SudoMode: "same_password",
		SecretCiphertext: ciphertext, SecretNonce: nonce,
		ReuseAllowed: true,
		CreatedBy:    "admin", CreatedAt: env.now,
	}); err != nil {
		t.Fatal(err)
	}
	base := map[string]any{
		"host": host, "port": 22, "username": "linyiyao",
		"sudo_mode": "same_password", "host_key_fingerprint": fingerprint,
		"confirm_host_key": true, "save_credential": false, "credential_id": credentialID,
	}
	resp := perform(t, env.admin, http.MethodPost, "/api/v1/deployments", base,
		map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("cross-host reuse without confirmation status = %d", resp.StatusCode)
	}
	base["allow_credential_reuse"] = true
	resp = perform(t, env.admin, http.MethodPost, "/api/v1/deployments", base,
		map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("confirmed cross-host reuse status = %d", resp.StatusCode)
	}
	var job store.DeploymentJob
	if err := json.NewDecoder(resp.Body).Decode(&job); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && job.Status != "succeeded" {
		time.Sleep(10 * time.Millisecond)
		resp = perform(t, env.admin, http.MethodGet, "/api/v1/deployments/"+job.ID, nil,
			map[string]string{"Cookie": cookie})
		_ = json.NewDecoder(resp.Body).Decode(&job)
	}
	if job.Status != "succeeded" {
		t.Fatalf("confirmed reuse deployment = %#v", job)
	}
	deployer.mu.Lock()
	captured := string(deployer.captured)
	deployer.mu.Unlock()
	if captured != string(secret) {
		t.Fatalf("deployer received %q, want saved secret", captured)
	}
	var audited bool
	for _, audit := range env.store.Audits() {
		if audit.Action == "deployment.create" && audit.Target == job.ID {
			audited = audit.Details["credential_reused"] == true &&
				audit.Details["credential_source_host"] == "172.16.50.132"
		}
	}
	if !audited {
		t.Fatal("cross-host credential reuse was not recorded in administrative audit")
	}
}

func TestDeploymentDoesNotStartWhenAuditCannotBeRecorded(t *testing.T) {
	env, ops, deployer := newOpsTestEnv(t)
	cookie := env.login(t)
	host, fingerprint := seedScannedHost(t, ops)
	credentialID := "0190f5be-6c00-7000-8000-000000000206"
	ciphertext, nonce, err := env.service.Vault.Encrypt(credentialID, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ops.CreateCredential(context.Background(), store.SavedCredential{
		ID: credentialID, Host: "172.16.50.132", Port: 22, Username: "linyiyao",
		AuthType: "password", SudoMode: "same_password", SecretCiphertext: ciphertext, SecretNonce: nonce,
		ReuseAllowed: true,
		CreatedAt:    env.now,
	}); err != nil {
		t.Fatal(err)
	}
	env.service.Store = auditFailingStore{Store: env.store}
	env.admin = NewAdminHandler(env.service)
	resp := perform(t, env.admin, http.MethodPost, "/api/v1/deployments", map[string]any{
		"host": host, "port": 22, "username": "linyiyao", "sudo_mode": "same_password",
		"credential_id": credentialID, "allow_credential_reuse": true,
		"host_key_fingerprint": fingerprint, "confirm_host_key": true, "save_credential": false,
	}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("audit failure deployment status = %d", resp.StatusCode)
	}
	time.Sleep(30 * time.Millisecond)
	deployer.mu.Lock()
	captured := len(deployer.captured)
	deployer.mu.Unlock()
	if captured != 0 {
		t.Fatal("deployer started even though the mandatory audit record failed")
	}
	jobs, err := ops.ListDeployments(context.Background(), 10)
	if err != nil || len(jobs) != 1 || jobs[0].Status != "failed" {
		t.Fatalf("failed deployment record = %#v, %v", jobs, err)
	}
}

func TestCredentialReuseScopeRequiresReasonAndIsAudited(t *testing.T) {
	env, ops, _ := newOpsTestEnv(t)
	cookie := env.login(t)
	credentialID := "0190f5be-6c00-7000-8000-000000000207"
	if err := ops.CreateCredential(context.Background(), store.SavedCredential{
		ID: credentialID, Host: "172.16.50.132", Port: 22, Username: "linyiyao",
		AuthType: "password", SudoMode: "same_password", CreatedAt: env.now,
	}); err != nil {
		t.Fatal(err)
	}
	resp := perform(t, env.admin, http.MethodPost, "/api/v1/credentials/"+credentialID+"/reuse", map[string]any{
		"allowed": true,
	}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("reuse scope without reason status = %d", resp.StatusCode)
	}
	resp = perform(t, env.admin, http.MethodPost, "/api/v1/credentials/"+credentialID+"/reuse", map[string]any{
		"allowed": true, "reason": "approved fleet rollout",
	}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enable reuse scope status = %d", resp.StatusCode)
	}
	saved, err := ops.GetCredential(context.Background(), credentialID)
	if err != nil || !saved.ReuseAllowed {
		t.Fatalf("credential reuse scope = %#v, %v", saved, err)
	}
	var audited bool
	for _, audit := range env.store.Audits() {
		audited = audited || audit.Action == "credential.reuse_scope" && audit.Target == credentialID &&
			audit.Details["reuse_allowed"] == true && audit.Details["reason"] == "approved fleet rollout"
	}
	if !audited {
		t.Fatal("credential reuse scope change was not audited")
	}
}

func TestScanScopeRejectsArbitraryCIDR(t *testing.T) {
	env, _, _ := newOpsTestEnv(t)
	cookie := env.login(t)
	resp := perform(t, env.admin, http.MethodPost, "/api/v1/scan/runs", map[string]string{"scope_cidr": "10.0.0.0/24"}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("arbitrary scan CIDR status = %d", resp.StatusCode)
	}
}

func TestDeletingSavedCredentialCreatesRevocationAlertWithoutSecret(t *testing.T) {
	env, ops, _ := newOpsTestEnv(t)
	cookie := env.login(t)
	credentialID := "0190f5be-6c00-7000-8000-000000000202"
	if err := ops.CreateCredential(context.Background(), store.SavedCredential{
		ID: credentialID, Label: "pilot-admin", Host: "172.16.50.135", Port: 22,
		Username: "deployer", AuthType: "password", SudoMode: "same_password",
		SecretCiphertext: []byte("ciphertext-material"), SecretNonce: []byte("nonce-material"),
		CreatedBy: "admin", CreatedAt: env.now,
	}); err != nil {
		t.Fatal(err)
	}
	resp := perform(t, env.admin, http.MethodDelete, "/api/v1/credentials/"+credentialID, map[string]string{
		"reason": "host retired",
	}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete credential status = %d", resp.StatusCode)
	}
	alerts, err := env.store.ListAlerts(context.Background(), "open", 20)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, alert := range alerts {
		if alert.Kind != "credential_revoked" {
			continue
		}
		found = true
		if alert.Resource != "172.16.50.135" || alert.Subject != "deployer" || alert.Evidence["reason"] != "host retired" {
			t.Fatalf("revocation alert = %#v", alert)
		}
		encoded, _ := json.Marshal(alert)
		if strings.Contains(string(encoded), "ciphertext-material") || strings.Contains(string(encoded), "nonce-material") {
			t.Fatalf("credential material leaked into alert: %s", encoded)
		}
	}
	if !found {
		t.Fatalf("no credential_revoked alert in %#v", alerts)
	}
}
