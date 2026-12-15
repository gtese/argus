package httpapi

import (
	"crypto/ecdsa"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	argusoidc "github.com/gtese/argus/server/internal/oidc"
	"github.com/gtese/argus/server/internal/store"
)

type enrolledTestDevice struct {
	cookie       string
	deviceID     string
	key          *ecdsa.PrivateKey
	agentHeaders map[string]string
}

func enrollTestDevice(t *testing.T, env *testEnv) enrolledTestDevice {
	t.Helper()
	cookie := env.login(t)
	resp := perform(t, env.admin, http.MethodPost, "/api/v1/enrollment-tokens",
		map[string]string{"label": "phase2"}, map[string]string{"Cookie": cookie})
	var tokenResponse struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokenResponse); err != nil {
		t.Fatal(err)
	}
	key, csr := makeCSR(t)
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/enroll", map[string]string{
		"token": tokenResponse.Token, "csr_pem": csr,
		"hostname": "host-phase2", "ip": "172.16.50.135", "agent_version": "0.2.0",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enroll status = %d", resp.StatusCode)
	}
	var enrolled struct {
		DeviceID string `json:"device_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&enrolled); err != nil {
		t.Fatal(err)
	}
	return enrolledTestDevice{
		cookie: cookie, deviceID: enrolled.DeviceID, key: key,
		agentHeaders: map[string]string{
			"X-Argus-Client-Verify": "SUCCESS",
			"X-Argus-Client-CN":     "CN=" + enrolled.DeviceID,
		},
	}
}

func TestWhitelistAndAlertAPIs(t *testing.T) {
	env := newTestEnv(t)
	device := enrollTestDevice(t, env)

	resp := perform(t, env.admin, http.MethodPost, "/api/v1/whitelist", map[string]string{
		"type": "domain", "value": "*.OpenAI.COM.", "label": "AI", "reason": "approved service",
	}, map[string]string{"Cookie": device.cookie})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create domain rule status = %d", resp.StatusCode)
	}
	var created storeRuleResponse
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	if created.Value != "*.openai.com" || created.RuleType != "domain" {
		t.Fatalf("normalized rule = %#v", created)
	}
	resp = perform(t, env.admin, http.MethodPost, "/api/v1/whitelist", map[string]string{
		"type": "domain", "value": "*.openai.com", "reason": "duplicate",
	}, map[string]string{"Cookie": device.cookie})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate rule status = %d", resp.StatusCode)
	}
	resp = perform(t, env.admin, http.MethodPost, "/api/v1/whitelist", map[string]string{
		"type": "cidr", "value": "172.16.50.7/24", "reason": "management subnet",
	}, map[string]string{"Cookie": device.cookie})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create cidr rule status = %d", resp.StatusCode)
	}

	network := func(sequence uint64, id, ip, domain string) v1.Event {
		return v1.Event{
			ID: id, SchemaVersion: v1.SchemaVersion, DeviceID: device.deviceID, Sequence: sequence,
			CollectedAt: env.now, ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindNetworkConnect,
			Host:    v1.Host{Hostname: "host-phase2", IP: "172.16.50.135"},
			Actor:   &v1.Actor{UID: 1000, EUID: 1000, Username: "alice"},
			Process: &v1.Process{PID: 8, PPID: 1, Executable: "/usr/bin/curl"},
			Flow: &v1.Flow{
				SourceIP: "172.16.50.135", DestinationIP: ip, DestinationPort: 443,
				Protocol: "tcp", Domain: domain, DomainSource: "sni",
				DomainVisibility: v1.VisibilityKnown,
			},
		}
	}
	internal := network(1, uniqueTestID(101), "8.8.8.8", "api.openai.com")
	external1 := network(2, uniqueTestID(102), "8.8.4.4", "")
	external2 := network(3, uniqueTestID(103), "8.8.4.4", "")
	b1 := signedBatch(t, device.key, device.deviceID, "", 1, uniqueTestID(201), internal)
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/events", b1, device.agentHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("internal ingest status = %d", resp.StatusCode)
	}
	b2 := signedBatch(t, device.key, device.deviceID, b1.BatchHash, 2, uniqueTestID(202), external1)
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/events", b2, device.agentHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("external ingest 1 status = %d", resp.StatusCode)
	}
	b3 := signedBatch(t, device.key, device.deviceID, b2.BatchHash, 3, uniqueTestID(203), external2)
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/events", b3, device.agentHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("external ingest 2 status = %d", resp.StatusCode)
	}

	resp = perform(t, env.admin, http.MethodGet, "/api/v1/alerts?status=open", nil, map[string]string{"Cookie": device.cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list alerts status = %d", resp.StatusCode)
	}
	var alerts struct {
		Alerts []store.Alert `json:"alerts"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&alerts); err != nil {
		t.Fatal(err)
	}
	if len(alerts.Alerts) != 1 || alerts.Alerts[0].OccurrenceCount != 2 || alerts.Alerts[0].DestinationIP != "8.8.4.4" {
		t.Fatalf("alerts = %#v", alerts.Alerts)
	}
	alertID := alerts.Alerts[0].ID

	resp = perform(t, env.admin, http.MethodPost, "/api/v1/alerts/"+alertID+"/ack",
		map[string]string{"reason": "investigating"}, map[string]string{"Cookie": device.cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ack status = %d", resp.StatusCode)
	}
	var acked store.Alert
	_ = json.NewDecoder(resp.Body).Decode(&acked)
	if acked.Status != "acknowledged" {
		t.Fatalf("ack alert = %#v", acked)
	}
	resp = perform(t, env.admin, http.MethodPost, "/api/v1/alerts/"+alertID+"/close",
		map[string]string{"reason": "review complete"}, map[string]string{"Cookie": device.cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("close status = %d", resp.StatusCode)
	}
	resp = perform(t, env.admin, http.MethodPost, "/api/v1/alerts/"+alertID+"/ack",
		map[string]string{"reason": "too late"}, map[string]string{"Cookie": device.cookie})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("ack closed alert status = %d, want 409", resp.StatusCode)
	}

	resp = perform(t, env.admin, http.MethodDelete, "/api/v1/whitelist/"+created.ID,
		map[string]string{"reason": "cleanup"}, map[string]string{"Cookie": device.cookie})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete rule status = %d", resp.StatusCode)
	}
	resp = perform(t, env.admin, http.MethodDelete, "/api/v1/whitelist/"+created.ID,
		map[string]string{"reason": "again"}, map[string]string{"Cookie": device.cookie})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("delete missing rule status = %d", resp.StatusCode)
	}
}

type storeRuleResponse struct {
	ID       string `json:"id"`
	RuleType string `json:"type"`
	Value    string `json:"value"`
}

func TestOIDCStatusAndCallbackStateBinding(t *testing.T) {
	env := newTestEnv(t)
	manager := argusoidc.NewManager(argusoidc.Config{
		Issuer: "https://issuer.invalid/realms/tri", ClientID: "sec",
		ClientSecret: "secret", RedirectURL: "https://sec.tri.local/api/v1/auth/oidc/callback",
	})
	env.service.OIDC = manager
	env.admin = NewAdminHandler(env.service)

	resp := perform(t, env.admin, http.MethodGet, "/api/v1/auth/oidc/status", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status response = %d", resp.StatusCode)
	}
	var status struct {
		Enabled  bool   `json:"enabled"`
		LoginURL string `json:"login_url"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&status)
	if !status.Enabled || status.LoginURL != "/api/v1/auth/oidc/login" {
		t.Fatalf("status = %#v", status)
	}
	resp = perform(t, env.admin, http.MethodGet, "/api/v1/auth/oidc/callback?state=missing&code=code", nil, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("state-mismatched callback status = %d, want 400", resp.StatusCode)
	}
}

func TestSessionAuditRecordsAuthenticationMethodAndSubject(t *testing.T) {
	env := newTestEnv(t)
	issued, err := env.service.Sessions.Issue(env.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.store.CreateSession(t.Context(), store.Session{
		TokenHash: issued.TokenHash, Username: "oidc-admin", AuthMethod: "oidc",
		Subject: "subject-123", ExpiresAt: issued.ExpiresAt,
	}); err != nil {
		t.Fatal(err)
	}
	cookie := "argus_session=" + issued.CookieToken
	resp := perform(t, env.admin, http.MethodPost, "/api/v1/whitelist", map[string]string{
		"type": "cidr", "value": "172.16.0.0/16", "reason": "internal",
	}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create whitelist status = %d", resp.StatusCode)
	}
	for _, audit := range env.store.Audits() {
		if audit.Action == "whitelist.create" {
			if audit.Details["auth_method"] != "oidc" || audit.Details["auth_subject"] != "subject-123" {
				t.Fatalf("audit details = %#v", audit.Details)
			}
			return
		}
	}
	t.Fatal("whitelist.create audit was not recorded")
}

func TestOIDCLoginWindowLimiter(t *testing.T) {
	limiter := newWindowLimiter(2, time.Minute)
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	if !limiter.allow("172.16.50.10", now) || !limiter.allow("172.16.50.10", now) {
		t.Fatal("initial requests should be allowed")
	}
	if limiter.allow("172.16.50.10", now.Add(time.Second)) {
		t.Fatal("request above the window limit was allowed")
	}
	if !limiter.allow("172.16.50.10", now.Add(time.Minute)) {
		t.Fatal("request after window reset should be allowed")
	}
}
