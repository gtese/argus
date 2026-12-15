package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"testing"
	"time"
)

func TestPostgresOpsStoreIntegration(t *testing.T) {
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
	runID, _ := NewID()
	run := ScanRun{ID: runID, ScopeCIDR: "172.16.50.0/24", Status: "queued", RequestedBy: "admin-" + suffix, CreatedAt: now}
	if err := repository.CreateScanRun(ctx, run); err != nil {
		t.Fatal(err)
	}
	host := ScanHost{RunID: runID, Address: "172.16.50.135", Reachable: true, OpenPorts: []int{22, 443}, SSHOpen: true, SSHHostKeyAlgorithm: "ssh-ed25519", SSHHostKeyFingerprint: "SHA256:test", SSHHostKeyPublic: "public", ObservedAt: now}
	if err := repository.AddScanHost(ctx, host); err != nil {
		t.Fatal(err)
	}
	loadedHost, err := repository.LatestScannedHost(ctx, "172.16.50.135")
	if err != nil || loadedHost.SSHHostKeyFingerprint != host.SSHHostKeyFingerprint || len(loadedHost.OpenPorts) != 2 {
		t.Fatalf("LatestScannedHost = %#v, %v", loadedHost, err)
	}
	credentialID, _ := NewID()
	credential := SavedCredential{ID: credentialID, Label: "test-" + suffix, Host: "172.16.50.135", Port: 22, Username: "deploy", AuthType: "password", SudoMode: "same_password", SecretCiphertext: []byte{1, 2, 3}, SecretNonce: []byte{4, 5, 6}, CreatedBy: "admin", CreatedAt: now}
	if err := repository.CreateCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}
	loadedCredential, err := repository.GetCredential(ctx, credentialID)
	if err != nil || string(loadedCredential.SecretCiphertext) != string(credential.SecretCiphertext) {
		t.Fatalf("GetCredential = %#v, %v", loadedCredential, err)
	}
	jobID, _ := NewID()
	job := DeploymentJob{ID: jobID, Host: host.Address, Port: 22, Username: "deploy", AuthType: "password", SudoMode: "same_password", ExpectedHostKeyFP: host.SSHHostKeyFingerprint, SavedCredentialID: credentialID, Status: "queued", Phase: "requested", CreatedBy: "admin", CreatedAt: now}
	if err := repository.CreateDeployment(ctx, job); err != nil {
		t.Fatal(err)
	}
	started := now.Add(time.Second)
	job.Status, job.Phase, job.StartedAt = "running", "connecting", &started
	if err := repository.UpdateDeployment(ctx, job); err != nil {
		t.Fatal(err)
	}
	loadedJob, err := repository.GetDeployment(ctx, jobID)
	if err != nil || loadedJob.Status != "running" || loadedJob.SavedCredentialID != credentialID {
		t.Fatalf("GetDeployment = %#v, %v", loadedJob, err)
	}
	if err := repository.DeleteCredential(ctx, credentialID); err != nil {
		t.Fatal(err)
	}
	loadedJob, err = repository.GetDeployment(ctx, jobID)
	if err != nil || loadedJob.SavedCredentialID != "" {
		t.Fatalf("credential delete did not null deployment reference: %#v, %v", loadedJob, err)
	}
}
