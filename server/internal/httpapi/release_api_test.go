package httpapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/delivery"
	"github.com/gtese/argus/server/internal/store"
)

func testSignedRelease(t *testing.T) *delivery.Package {
	t.Helper()
	dir := t.TempDir()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"argus-agent":         []byte("release-agent-binary"),
		"argus-agent.service": []byte("[Unit]\nDescription=Argus test\n"),
		"tri.local_ca.crt":    []byte("test-ca"),
	}
	digest := func(data []byte) string {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
	manifest, err := json.Marshal(delivery.Release{
		Version: "0.3.0", OS: "linux", Arch: "amd64", PublishedAt: time.Now().UTC(),
		AgentSHA256:   digest(files["argus-agent"]),
		ServiceSHA256: digest(files["argus-agent.service"]),
		CASHA256:      digest(files["tri.local_ca.crt"]),
	})
	if err != nil {
		t.Fatal(err)
	}
	files["manifest.json"] = manifest
	files["manifest.sig"] = []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(private, manifest)) + "\n")
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	pkg, err := delivery.LoadRelease(dir, base64.StdEncoding.EncodeToString(public))
	if err != nil {
		t.Fatal(err)
	}
	return pkg
}

func TestAgentReleaseEndpointsRequireEnrolledMTLSAndServeVerifiedBytes(t *testing.T) {
	env := newTestEnv(t)
	device := enrollTestDevice(t, env)
	pkg := testSignedRelease(t)
	env.service.Release = pkg
	agent := NewAgentHandler(env.service)

	resp := perform(t, agent, http.MethodGet, "/agent/v1/releases/current", nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("without mTLS status = %d", resp.StatusCode)
	}
	resp = perform(t, agent, http.MethodGet, "/agent/v1/releases/current", nil, map[string]string{
		"X-Argus-Client-Verify": "SUCCESS", "X-Argus-Client-CN": "CN=not-enrolled",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unknown device status = %d", resp.StatusCode)
	}

	resp = perform(t, agent, http.MethodGet, "/agent/v1/releases/current", nil, device.agentHeaders)
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != string(pkg.Manifest) {
		t.Fatalf("current status=%d body=%q", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Argus-Release-Version") != "0.3.0" ||
		resp.Header.Get("X-Argus-Release-Signature") != pkg.SignatureBase64 {
		t.Fatalf("release headers = %#v", resp.Header)
	}

	resp = perform(t, agent, http.MethodGet, "/agent/v1/releases/0.3.0/artifacts/argus-agent", nil, device.agentHeaders)
	body, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "release-agent-binary" {
		t.Fatalf("artifact status=%d body=%q", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Argus-Artifact-SHA256") != pkg.Release.AgentSHA256 {
		t.Fatalf("artifact digest header = %q", resp.Header.Get("X-Argus-Artifact-SHA256"))
	}

	for _, target := range []string{
		"/agent/v1/releases/0.2.9/artifacts/argus-agent",
		"/agent/v1/releases/0.3.0/artifacts/manifest.json",
		"/agent/v1/releases/0.3.0/artifacts/..%2Fmanifest.json",
	} {
		resp = perform(t, agent, http.MethodGet, target, nil, device.agentHeaders)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s status = %d, want 404", target, resp.StatusCode)
		}
	}
}

func TestReleaseEndpointUnavailableWithoutSignedRelease(t *testing.T) {
	env := newTestEnv(t)
	device := enrollTestDevice(t, env)
	resp := perform(t, env.agent, http.MethodGet, "/agent/v1/releases/current", nil, device.agentHeaders)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
}

func TestReleaseStatusTracksRollbackTelemetryAndAudit(t *testing.T) {
	env := newTestEnv(t)
	device := enrollTestDevice(t, env)
	env.service.Release = testSignedRelease(t)
	admin := NewAdminHandler(env.service)
	now := env.now.Add(time.Minute)
	event := v1.Event{
		ID: "0190f5be-6c00-7000-8000-000000000901", SchemaVersion: v1.SchemaVersion,
		DeviceID: device.deviceID, Sequence: 1, CollectedAt: now, ClockTrust: v1.ClockTrustReliable,
		Kind: v1.EventKindClientHeartbeat, Host: v1.Host{Hostname: "host-phase2", IP: "172.16.50.135"},
		Attributes: map[string]string{
			"agent_version": "0.2.0", "update_state": "rolled_back",
			"previous_version": "0.2.0", "update_target_version": "0.3.0",
			"rollback_count": "1", "update_error": "new process did not become healthy",
			"last_release_check_at": now.Format(time.RFC3339Nano),
		},
	}
	batch := signedBatch(t, device.key, device.deviceID, "", 1, event.ID, event)
	if _, err := env.store.AcceptBatch(context.Background(), device.deviceID, batch, now); err != nil {
		t.Fatal(err)
	}
	resp := perform(t, admin, http.MethodGet, "/api/v1/releases/status", nil, map[string]string{"Cookie": device.cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status endpoint = %d", resp.StatusCode)
	}
	var status struct {
		Current        string         `json:"current_version"`
		FailedVersions []string       `json:"failed_versions"`
		RollbackCount  uint64         `json:"rollback_count"`
		States         map[string]int `json:"update_states"`
		Devices        []store.Device `json:"devices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}
	if status.Current != "0.3.0" || len(status.FailedVersions) != 1 || status.FailedVersions[0] != "0.3.0" ||
		status.RollbackCount != 1 || status.States["rolled_back"] != 1 {
		t.Fatalf("unexpected release status: %+v", status)
	}
	if len(status.Devices) != 1 || status.Devices[0].PreviousVersion != "0.2.0" ||
		status.Devices[0].UpdateTargetVersion != "0.3.0" || status.Devices[0].UpdateError == "" {
		t.Fatalf("release telemetry missing: %+v", status.Devices)
	}
	audits := env.store.Audits()
	found := false
	for _, audit := range audits {
		if audit.Action == "release.rollback" && strings.Contains(audit.Actor, device.deviceID) {
			found = true
			if strings.Contains(audit.Details["error"].(string), "VerySecret") {
				t.Fatal("rollback audit leaked a secret")
			}
		}
	}
	if !found {
		t.Fatal("release rollback audit was not written")
	}
}
