package httpapi

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/archive"
	"github.com/gtese/argus/server/internal/fingerprint"
	"github.com/gtese/argus/server/internal/store"
)

func contentMatchEvent(deviceID string, sequence uint64, at time.Time, rawAttr bool) v1.Event {
	event := v1.Event{
		ID: uniqueTestID(int(sequence) + 500), SchemaVersion: v1.SchemaVersion,
		DeviceID: deviceID, Sequence: sequence, CollectedAt: at, ClockTrust: v1.ClockTrustReliable,
		Kind: v1.EventKindContentMatch, Host: v1.Host{Hostname: "host-phase2", IP: "172.16.50.135"},
		Actor:   &v1.Actor{UID: 1000, EUID: 1000, Username: "alice"},
		Process: &v1.Process{PID: 99, PPID: 1, Executable: "/usr/bin/curl"},
		Flow: &v1.Flow{
			DestinationIP: "93.184.216.34", DestinationPort: 443, Protocol: "tcp",
			Domain: "example.com", DomainSource: "sni", DomainVisibility: v1.VisibilityKnown,
		},
		Content: &v1.ContentEvidence{
			Visibility: v1.VisibilityScanned, RuleIDs: []string{"private-key-pem"},
			ContentType: "private_key", MatchCount: 1,
			MaskedHash: "hmac-sha256:" + strings.Repeat("a", 16),
		},
		Attributes: map[string]string{"tool": "curl", "capture_adapter": "openssl_ssl_write"},
	}
	if rawAttr {
		event.Attributes["body"] = "raw-secret-must-not-persist"
	}
	return event
}

func TestContentMatchEvidenceAndAlertAPI(t *testing.T) {
	env := newTestEnv(t)
	device := enrollTestDevice(t, env)
	bad := contentMatchEvent(device.deviceID, 1, env.now, true)
	badBatch := signedBatch(t, device.key, device.deviceID, "", 1, uniqueTestID(501), bad)
	resp := perform(t, env.agent, http.MethodPost, "/agent/v1/events", badBatch, device.agentHeaders)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unsafe content evidence status = %d", resp.StatusCode)
	}

	event := contentMatchEvent(device.deviceID, 1, env.now, false)
	batch := signedBatch(t, device.key, device.deviceID, "", 1, uniqueTestID(502), event)
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/events", batch, device.agentHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("content match ingest status = %d", resp.StatusCode)
	}
	resp = perform(t, env.admin, http.MethodGet, "/api/v1/alerts?status=open", nil, map[string]string{"Cookie": device.cookie})
	var alerts struct {
		Alerts []store.Alert `json:"alerts"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&alerts); err != nil {
		t.Fatal(err)
	}
	if len(alerts.Alerts) != 1 || alerts.Alerts[0].Kind != "content_match" || alerts.Alerts[0].Severity != "critical" {
		t.Fatalf("alerts = %+v", alerts.Alerts)
	}
	if strings.Contains(alerts.Alerts[0].Message, "raw-secret") {
		t.Fatal("raw content leaked into alert")
	}
}

func TestContentMatchAtInternalDestinationIsRejectedWithoutAlert(t *testing.T) {
	env := newTestEnv(t)
	device := enrollTestDevice(t, env)
	resp := perform(t, env.admin, http.MethodPost, "/api/v1/whitelist", map[string]string{
		"type": "cidr", "value": "172.16.0.0/16", "reason": "internal network",
	}, map[string]string{"Cookie": device.cookie})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create whitelist status = %d", resp.StatusCode)
	}
	event := contentMatchEvent(device.deviceID, 1, env.now, false)
	event.Flow.DestinationIP = "172.16.50.140"
	event.Flow.Domain = ""
	batch := signedBatch(t, device.key, device.deviceID, "", 1, uniqueTestID(710), event)
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/events", batch, device.agentHeaders)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("internal content ingest status = %d, want 400", resp.StatusCode)
	}
	resp = perform(t, env.admin, http.MethodGet, "/api/v1/alerts?status=open", nil, map[string]string{"Cookie": device.cookie})
	var alerts struct {
		Alerts []store.Alert `json:"alerts"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&alerts); err != nil {
		t.Fatal(err)
	}
	if len(alerts.Alerts) != 0 {
		t.Fatalf("internal content alert created: %+v", alerts.Alerts)
	}
}

func TestFingerprintImportAndAgentDistributionAPI(t *testing.T) {
	env := newTestEnv(t)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := fingerprint.NewVerifier(hex.EncodeToString(publicKey))
	if err != nil {
		t.Fatal(err)
	}
	env.service.Fingerprints = verifier
	env.service.FingerprintKeyIDs = map[string]struct{}{"fp-key-01": {}}
	env.admin = NewAdminHandler(env.service)
	env.agent = NewAgentHandler(env.service)
	cookie := env.login(t)
	issued := env.now.UTC().Truncate(time.Second)
	digests := []string{strings.Repeat("b", 64), strings.Repeat("a", 64)}
	canonical := canonicalFingerprintBundle("2026.12.15.1", "fp-key-01", fingerprint.Algorithm, issued, digests)
	body := fingerprint.Bundle{
		Version: "2026.12.15.1", KeyID: "fp-key-01", Algorithm: fingerprint.Algorithm,
		IssuedAt: issued, Digests: digests,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, canonical)),
	}
	resp := perform(t, env.admin, http.MethodPost, "/api/v1/fingerprints/import", body, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("fingerprint import status = %d", resp.StatusCode)
	}
	if strings.Contains(readBody(t, resp), `"digests"`) {
		t.Fatal("admin import response exposed digests")
	}
	resp = perform(t, env.admin, http.MethodGet, "/api/v1/fingerprints", nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK || strings.Contains(readBody(t, resp), `"digests"`) {
		t.Fatalf("admin bundle list status=%d body exposed digests", resp.StatusCode)
	}
	resp = perform(t, env.agent, http.MethodGet, "/agent/v1/fingerprints/current", nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("agent bundle without mTLS headers status = %d", resp.StatusCode)
	}
	resp = perform(t, env.agent, http.MethodGet, "/agent/v1/fingerprints/current", nil, map[string]string{
		"X-Argus-Client-Verify": "SUCCESS", "X-Argus-Client-CN": "CN=0190f5be-6c00-7000-8000-000000000010",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("agent bundle status = %d", resp.StatusCode)
	}
	var distributed fingerprint.Bundle
	if err := json.NewDecoder(resp.Body).Decode(&distributed); err != nil {
		t.Fatal(err)
	}
	if len(distributed.Digests) != 2 || distributed.KeyID != "fp-key-01" {
		t.Fatalf("distributed bundle = %+v", distributed)
	}
	resp = perform(t, env.admin, http.MethodPost, "/api/v1/fingerprints/import", body, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate bundle status = %d", resp.StatusCode)
	}
	delete(env.service.FingerprintKeyIDs, "fp-key-01")
	env.service.FingerprintKeyIDs["fp-key-02"] = struct{}{}
	blockedIssued := issued.Add(time.Minute)
	blockedCanonical := canonicalFingerprintBundle("2026.12.15.2", "fp-key-01", fingerprint.Algorithm, blockedIssued, digests)
	blocked := fingerprint.Bundle{
		Version: "2026.12.15.2", KeyID: "fp-key-01", Algorithm: fingerprint.Algorithm,
		IssuedAt: blockedIssued, Digests: digests,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, blockedCanonical)),
	}
	resp = perform(t, env.admin, http.MethodPost, "/api/v1/fingerprints/import", blocked, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("disallowed key_id status = %d", resp.StatusCode)
	}
}

func TestArchiveRunVerifyAndStatusAPI(t *testing.T) {
	env := newTestEnv(t)
	device := enrollTestDevice(t, env)
	manager, err := archive.NewManager(env.store, archive.Config{
		Directory: t.TempDir(), EncryptionKey: strings.Repeat("55", 32),
		SigningKey: strings.Repeat("66", 32), OnlineRetention: 30 * 24 * time.Hour,
		BatchSize: 10, Now: func() time.Time { return env.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	env.service.Archive = manager
	env.admin = NewAdminHandler(env.service)

	old := env.now.Add(-40 * 24 * time.Hour)
	event := v1.Event{
		ID: uniqueTestID(700), SchemaVersion: v1.SchemaVersion, DeviceID: device.deviceID,
		Sequence: 1, CollectedAt: old, ClockTrust: v1.ClockTrustReliable,
		Kind: v1.EventKindClientHeartbeat, Host: v1.Host{Hostname: "host-phase2", IP: "172.16.50.135"},
		Attributes: map[string]string{"marker": "archive-plaintext-marker"},
	}
	batch := signedBatch(t, device.key, device.deviceID, "", 1, uniqueTestID(701), event)
	resp := perform(t, env.agent, http.MethodPost, "/agent/v1/events", batch, device.agentHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("old event ingest status = %d", resp.StatusCode)
	}
	resp = perform(t, env.admin, http.MethodPost, "/api/v1/archive/run", map[string]bool{"dry_run": true}, map[string]string{"Cookie": device.cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dry run status=%d", resp.StatusCode)
	}
	var dryRun store.ArchiveRun
	if err := json.NewDecoder(resp.Body).Decode(&dryRun); err != nil {
		t.Fatal(err)
	}
	if !dryRun.DryRun || dryRun.EventsArchived != 1 {
		t.Fatalf("dry run = %+v", dryRun)
	}
	resp = perform(t, env.admin, http.MethodPost, "/api/v1/archive/run", map[string]bool{"dry_run": false}, map[string]string{"Cookie": device.cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("archive run status = %d", resp.StatusCode)
	}
	var run store.ArchiveRun
	if err := json.NewDecoder(resp.Body).Decode(&run); err != nil {
		t.Fatal(err)
	}
	if run.Segments != 1 || run.EventsArchived != 1 || run.Status != "succeeded" {
		t.Fatalf("archive run = %+v", run)
	}
	resp = perform(t, env.admin, http.MethodGet, "/api/v1/archive/segments", nil, map[string]string{"Cookie": device.cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("segments status = %d", resp.StatusCode)
	}
	var segments struct {
		Segments []store.ArchiveSegment `json:"segments"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&segments); err != nil {
		t.Fatal(err)
	}
	if len(segments.Segments) != 1 {
		t.Fatalf("segments = %+v", segments.Segments)
	}
	resp = perform(t, env.admin, http.MethodPost, "/api/v1/archive/"+segments.Segments[0].ID+"/verify", nil, map[string]string{"Cookie": device.cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verify status = %d", resp.StatusCode)
	}
	resp = perform(t, env.admin, http.MethodGet, "/api/v1/archive/status", nil, map[string]string{"Cookie": device.cookie})
	if resp.StatusCode != http.StatusOK || !strings.Contains(readBody(t, resp), `"archived_events"`) {
		t.Fatalf("status endpoint failed: %d", resp.StatusCode)
	}
}

func canonicalFingerprintBundle(version, keyID, algorithm string, issued time.Time, digests []string) []byte {
	sorted := append([]string(nil), digests...)
	sort.Strings(sorted)
	var b bytes.Buffer
	for _, line := range []string{
		fingerprint.CanonicalVersion, version, keyID, algorithm, issued.UTC().Format(time.RFC3339Nano),
	} {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteString(strings.Join(sorted, "\n"))
	b.WriteByte('\n')
	return b.Bytes()
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
