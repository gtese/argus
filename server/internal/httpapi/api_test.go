package httpapi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/auth"
	"github.com/gtese/argus/server/internal/pki"
	"github.com/gtese/argus/server/internal/store"
)

type testEnv struct {
	admin     http.Handler
	agent     http.Handler
	store     *store.MemoryStore
	now       time.Time
	clientKey *ecdsa.PrivateKey
	service   Service
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	rootCert := filepath.Join(dir, "root.crt")
	rootKey := filepath.Join(dir, "root.key")
	issuingCert := filepath.Join(dir, "issuing.crt")
	issuingKey := filepath.Join(dir, "issuing.key")
	now := time.Now().UTC().Truncate(time.Second)
	if err := pki.InitCA(rootCert, rootKey, issuingCert, issuingKey, now); err != nil {
		t.Fatal(err)
	}
	issuer, err := pki.LoadIssuer(issuingCert, issuingKey, rootCert)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := auth.HashPassword("a-very-strong-admin-password")
	if err != nil {
		t.Fatal(err)
	}
	repository := store.NewMemoryStore()
	if err := repository.EnsureLocalAdmin(t.Context(), store.LocalAdmin{Username: "admin", PasswordHash: hash}); err != nil {
		t.Fatal(err)
	}
	codec, err := auth.NewSessionCodec(bytes.Repeat([]byte("s"), 32), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	service := Service{
		Store: repository, Sessions: codec, Issuer: issuer,
		Now: func() time.Time { return now }, AllowedOrigin: "https://sec.tri.local",
	}
	return &testEnv{
		admin: NewAdminHandler(service), agent: NewAgentHandler(service),
		store: repository, now: now, service: service,
	}
}

func perform(t *testing.T, handler http.Handler, method, target string, body any, headers map[string]string) *http.Response {
	t.Helper()
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, target, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
		req.Header.Set("Origin", "https://sec.tri.local")
	}
	for key, value := range headers {
		if key == "Cookie" {
			req.Header.Add("Cookie", value)
		} else {
			req.Header.Set(key, value)
		}
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec.Result()
}

func (e *testEnv) login(t *testing.T) string {
	t.Helper()
	resp := perform(t, e.admin, http.MethodPost, "/api/v1/auth/login", map[string]string{
		"username": "admin", "password": "a-very-strong-admin-password",
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d", resp.StatusCode)
	}
	cookies := resp.Cookies()
	if len(cookies) != 1 || cookies[0].Name != auth.CookieName || !cookies[0].HttpOnly || !cookies[0].Secure {
		t.Fatalf("unexpected session cookie: %#v", cookies)
	}
	return cookies[0].Name + "=" + cookies[0].Value
}

func makeCSR(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "client-controlled"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func signedBatch(t *testing.T, key *ecdsa.PrivateKey, deviceID, prev string, sequence uint64, eventID string, event v1.Event) v1.Batch {
	t.Helper()
	hash, err := v1.ChainHash(prev, []v1.Event{event})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := v1.BatchHashBytes(hash)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest)
	if err != nil {
		t.Fatal(err)
	}
	return v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: eventID + "-batch", DeviceID: deviceID,
		PrevChainHash: prev, BatchHash: hash, Signature: base64.StdEncoding.EncodeToString(sig),
		Events: []v1.Event{event},
	}
}

func TestLoginEnrollIngestAndDashboard(t *testing.T) {
	env := newTestEnv(t)
	cookie := env.login(t)

	resp := perform(t, env.admin, http.MethodPost, "/api/v1/enrollment-tokens",
		map[string]string{"label": "pilot-1"}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("token status = %d", resp.StatusCode)
	}
	var tokenResponse struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokenResponse); err != nil {
		t.Fatal(err)
	}
	key, csr := makeCSR(t)
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/enroll", map[string]string{
		"token": tokenResponse.Token, "csr_pem": csr,
		"hostname": "trivm110", "ip": "172.16.50.110", "agent_version": "0.1.0",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enroll status = %d", resp.StatusCode)
	}
	var enrolled struct {
		DeviceID string `json:"device_id"`
		CertPEM  string `json:"certificate_pem"`
		CAPEM    string `json:"ca_certificate_pem"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&enrolled); err != nil {
		t.Fatal(err)
	}
	if enrolled.DeviceID == "" || enrolled.CertPEM == "" || enrolled.CAPEM == "" {
		t.Fatalf("incomplete enrollment response: %#v", enrolled)
	}

	event := v1.Event{
		ID: uniqueTestID(1), SchemaVersion: v1.SchemaVersion, DeviceID: enrolled.DeviceID,
		Sequence: 1, CollectedAt: env.now, ClockTrust: v1.ClockTrustReliable,
		Kind:       v1.EventKindClientHeartbeat,
		Host:       v1.Host{Hostname: "trivm110", IP: "172.16.50.110"},
		Attributes: map[string]string{"os": "Rocky Linux 8.10"},
	}
	batch := signedBatch(t, key, enrolled.DeviceID, "", 1, uniqueTestID(2), event)
	agentHeaders := map[string]string{
		"X-Argus-Client-Verify": "SUCCESS",
		"X-Argus-Client-CN":     "/CN=" + enrolled.DeviceID,
	}
	clientReceivedAt := env.now
	clientTimestamped := event
	clientTimestamped.ReceivedAt = &clientReceivedAt
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/events",
		signedBatch(t, key, enrolled.DeviceID, "", 1, uniqueTestID(2), clientTimestamped), agentHeaders)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("client received_at status = %d, want 400", resp.StatusCode)
	}
	tampered := batch
	tampered.Signature = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0}, 64))
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/events", tampered, agentHeaders)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tampered signature status = %d, want 401", resp.StatusCode)
	}
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/events", batch, agentHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ingest status = %d", resp.StatusCode)
	}
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/events", batch, agentHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("replay status = %d", resp.StatusCode)
	}
	var replay store.AcceptResult
	if err := json.NewDecoder(resp.Body).Decode(&replay); err != nil {
		t.Fatal(err)
	}
	if !replay.Replayed || replay.Inserted != 0 {
		t.Fatalf("unexpected replay result: %#v", replay)
	}
	event2 := event
	event2.ID = uniqueTestID(3)
	event2.Sequence = 2
	batch2 := signedBatch(t, key, enrolled.DeviceID, batch.BatchHash, 2, event2.ID, event2)
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/events", batch2, agentHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second ingest status = %d", resp.StatusCode)
	}
	conflictEvent := event2
	conflictEvent.Sequence = 3
	conflictBatch := signedBatch(t, key, enrolled.DeviceID, batch2.BatchHash, 3, uniqueTestID(4), conflictEvent)
	conflictBatch.BatchID = uniqueTestID(5) + "-batch"
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/events", conflictBatch, agentHeaders)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("event id conflict status = %d, want 409", resp.StatusCode)
	}
	recoveryEvent := conflictEvent
	recoveryEvent.ID = uniqueTestID(6)
	recoveryBatch := signedBatch(t, key, enrolled.DeviceID, batch2.BatchHash, 3, recoveryEvent.ID, recoveryEvent)
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/events", recoveryBatch, agentHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("post-conflict chain status = %d, want 200", resp.StatusCode)
	}

	resp = perform(t, env.admin, http.MethodGet, "/api/v1/dashboard", nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dashboard status = %d", resp.StatusCode)
	}
	var dashboard struct {
		ManagedDevices int   `json:"managed_devices"`
		OnlineDevices  int   `json:"online_devices"`
		RecentEvents   []any `json:"recent_events"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&dashboard); err != nil {
		t.Fatal(err)
	}
	if dashboard.ManagedDevices != 1 || dashboard.OnlineDevices != 1 || len(dashboard.RecentEvents) != 0 {
		t.Fatalf("unexpected dashboard: %#v", dashboard)
	}

	resp = perform(t, env.admin, http.MethodGet, "/api/v1/events", nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list events status = %d", resp.StatusCode)
	}
	var list struct {
		Events []store.EventRecord `json:"events"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	if len(list.Events) != 0 {
		t.Fatalf("heartbeats appeared in searchable audit events: %#v", list.Events)
	}
	internalEvents, _, err := env.store.ListEventsPage(t.Context(), store.EventQuery{
		DeviceID: enrolled.DeviceID, Kind: string(v1.EventKindClientHeartbeat),
		Limit: 10, IncludeInternal: true,
	})
	if err != nil || len(internalEvents) != 3 {
		t.Fatalf("internal heartbeat telemetry = %d, err=%v", len(internalEvents), err)
	}
}

func TestAdminMutationsRequireExactOrigin(t *testing.T) {
	env := newTestEnv(t)
	cookie := env.login(t)
	for _, origin := range []string{"https://evil.tri.local", ""} {
		resp := perform(t, env.admin, http.MethodPost, "/api/v1/enrollment-tokens",
			map[string]string{}, map[string]string{"Cookie": cookie, "Origin": origin})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("Origin %q status = %d, want 403", origin, resp.StatusCode)
		}
	}
	resp := perform(t, env.admin, http.MethodPost, "/api/v1/enrollment-tokens",
		map[string]string{}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("same-origin status = %d, want 201", resp.StatusCode)
	}
}

func TestEnrollmentTokenIsSingleUse(t *testing.T) {
	env := newTestEnv(t)
	cookie := env.login(t)
	resp := perform(t, env.admin, http.MethodPost, "/api/v1/enrollment-tokens", map[string]string{}, map[string]string{"Cookie": cookie})
	var tokenResponse struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tokenResponse)
	_, csr := makeCSR(t)
	body := map[string]string{
		"token": tokenResponse.Token, "csr_pem": csr,
		"hostname": "host-a", "ip": "172.16.50.135", "agent_version": "0.1.0",
	}
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/enroll", body, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("first enroll status = %d", resp.StatusCode)
	}
	_, secondCSR := makeCSR(t)
	body["csr_pem"] = secondCSR
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/enroll", body, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reused token status = %d, want 401", resp.StatusCode)
	}
}

func TestEventIngestRejectsIdentityMismatchAndUnredactedSecret(t *testing.T) {
	env := newTestEnv(t)
	cookie := env.login(t)
	resp := perform(t, env.admin, http.MethodPost, "/api/v1/enrollment-tokens", map[string]string{}, map[string]string{"Cookie": cookie})
	var tokenResponse struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tokenResponse)
	key, csr := makeCSR(t)
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/enroll", map[string]string{
		"token": tokenResponse.Token, "csr_pem": csr,
		"hostname": "host-a", "ip": "172.16.50.135", "agent_version": "0.1.0",
	}, nil)
	var enrolled struct {
		DeviceID string `json:"device_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&enrolled)
	event := v1.Event{
		ID: uniqueTestID(11), SchemaVersion: v1.SchemaVersion, DeviceID: enrolled.DeviceID,
		Sequence: 1, CollectedAt: env.now, ClockTrust: v1.ClockTrustReliable,
		Kind: v1.EventKindProcessExec, Host: v1.Host{Hostname: "host-a", IP: "172.16.50.135"},
		Process: &v1.Process{PID: 10, PPID: 1, Executable: "/usr/bin/curl", Args: []string{"curl", "--token", "secret"}},
	}
	batch := signedBatch(t, key, enrolled.DeviceID, "", 1, uniqueTestID(12), event)
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/events", batch, map[string]string{
		"X-Argus-Client-Verify": "SUCCESS", "X-Argus-Client-CN": "CN=wrong-device",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("identity mismatch status = %d", resp.StatusCode)
	}
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/events", batch, map[string]string{
		"X-Argus-Client-Verify": "SUCCESS", "X-Argus-Client-CN": "CN=" + enrolled.DeviceID,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unredacted secret status = %d", resp.StatusCode)
	}
}

func uniqueTestID(n int) string {
	return "0190f5be-6c00-7000-8000-" + pad12(n)
}

func pad12(n int) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 12)
	for i := range out {
		out[i] = '0'
	}
	for i := len(out) - 1; n > 0 && i >= 0; i-- {
		out[i] = digits[n%16]
		n /= 16
	}
	return string(out)
}
