package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/rules"
	"github.com/gtese/argus/server/internal/store"
)

func TestUserWhitelistManagementAPIAndAudit(t *testing.T) {
	env := newTestEnv(t)
	resp := perform(t, env.admin, http.MethodGet, "/api/v1/user-whitelist", nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list status = %d, want 401", resp.StatusCode)
	}
	cookie := env.login(t)
	resp = perform(t, env.admin, http.MethodGet, "/api/v1/user-whitelist", nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list status = %d", resp.StatusCode)
	}
	var listed struct {
		Entries []store.UserWhitelistEntry `json:"entries"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Entries) != 0 {
		t.Fatalf("initial user whitelist = %#v", listed.Entries)
	}
	for _, username := range []string{"", " tri-model-gw", "tri-model-gw ", "tri*model", "tri/model", "tri model", ".service", strings.Repeat("a", 129)} {
		resp := perform(t, env.admin, http.MethodPost, "/api/v1/user-whitelist", map[string]any{
			"username": username, "reason": "invalid test",
		}, map[string]string{"Cookie": cookie})
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("username %q status = %d, want 400", username, resp.StatusCode)
		}
	}
	resp = perform(t, env.admin, http.MethodPost, "/api/v1/user-whitelist", map[string]any{
		"username": "tri-model-gw", "label": " ", "reason": " ",
	}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing reason status = %d, want 400", resp.StatusCode)
	}
	resp = perform(t, env.admin, http.MethodPost, "/api/v1/user-whitelist", map[string]any{
		"username": "tri-model-gw", "label": " AI model gateway ", "reason": " approved service account ",
	}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create status = %d, body=%s", resp.StatusCode, readBody(t, resp))
	}
	var created store.UserWhitelistEntry
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	if created.ID == "" || created.Username != "tri-model-gw" || created.Label != "AI model gateway" ||
		created.Reason != "approved service account" || !created.Enabled || created.CreatedBy != "admin" ||
		!created.CreatedAt.Equal(env.now) {
		t.Fatalf("created entry = %#v", created)
	}
	resp = perform(t, env.admin, http.MethodPost, "/api/v1/user-whitelist", map[string]any{
		"username": "TRI-MODEL-GW", "reason": "case-insensitive duplicate",
	}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate status = %d, want 409", resp.StatusCode)
	}
	resp = perform(t, env.admin, http.MethodPost, "/api/v1/user-whitelist", map[string]any{
		"username": "disabled-user", "reason": "policy test", "enabled": false,
	}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create disabled status = %d", resp.StatusCode)
	}

	resp = perform(t, env.admin, http.MethodDelete, "/api/v1/user-whitelist/not-a-uuid",
		map[string]any{"reason": "bad id"}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid id status = %d, want 400", resp.StatusCode)
	}
	resp = perform(t, env.admin, http.MethodDelete, "/api/v1/user-whitelist/"+created.ID,
		map[string]any{"reason": "  "}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("delete without reason status = %d, want 400", resp.StatusCode)
	}
	resp = perform(t, env.admin, http.MethodDelete, "/api/v1/user-whitelist/"+created.ID,
		map[string]any{"reason": " retired gateway "}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete status = %d", resp.StatusCode)
	}
	resp = perform(t, env.admin, http.MethodDelete, "/api/v1/user-whitelist/"+created.ID,
		map[string]any{"reason": "already removed"}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("second delete status = %d, want 404", resp.StatusCode)
	}

	var createAudit, deleteAudit bool
	for _, audit := range env.store.Audits() {
		switch audit.Action {
		case "user_whitelist.create":
			if audit.Actor == "admin" && audit.Target == created.ID &&
				audit.Details["username"] == "tri-model-gw" &&
				audit.Details["reason"] == "approved service account" {
				createAudit = true
			}
		case "user_whitelist.delete":
			if audit.Actor == "admin" && audit.Target == created.ID &&
				audit.Details["username"] == "tri-model-gw" &&
				audit.Details["reason"] == "retired gateway" {
				deleteAudit = true
			}
		}
	}
	if !createAudit || !deleteAudit {
		t.Fatalf("user whitelist audits missing: create=%v delete=%v audits=%#v",
			createAudit, deleteAudit, env.store.Audits())
	}
}

func TestUserWhitelistSuppressesOnlyRoutineExternalAlerts(t *testing.T) {
	env := newTestEnv(t)
	device := enrollTestDevice(t, env)
	if _, err := env.store.CreateUserWhitelist(t.Context(), store.UserWhitelistEntry{
		Username: "tri-model-gw", Reason: "AI gateway service account", Enabled: true,
		CreatedBy: "admin", CreatedAt: env.now,
	}); err != nil {
		t.Fatal(err)
	}

	prev := ""
	ingest := func(sequence uint64, event v1.Event) {
		t.Helper()
		batch := signedBatch(t, device.key, device.deviceID, prev, sequence, event.ID+"-batch", event)
		resp := perform(t, env.agent, http.MethodPost, "/agent/v1/events", batch, device.agentHeaders)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("sequence %d ingest status = %d body=%s", sequence, resp.StatusCode, readBody(t, resp))
		}
		prev = batch.BatchHash
	}
	mgwConnect := externalNetworkEvent(device.deviceID, 1, uniqueTestID(901), "/usr/bin/node-22", env.now)
	mgwConnect.Actor.Username = "tri-model-gw"
	ingest(1, mgwConnect)
	aliceConnect := externalNetworkEvent(device.deviceID, 2, uniqueTestID(902), "/usr/bin/curl", env.now.Add(time.Second))
	ingest(2, aliceConnect)
	content := contentMatchEvent(device.deviceID, 3, env.now.Add(2*time.Second), false)
	content.ID = uniqueTestID(903)
	content.Actor.Username = "tri-model-gw"
	content.Process.Executable = "/usr/bin/node-22"
	content.Flow.DestinationIP = "8.140.217.18"
	content.Flow.Domain = "dashscope.aliyuncs.com"
	ingest(3, content)
	remote := v1.Event{
		ID: uniqueTestID(904), SchemaVersion: v1.SchemaVersion, DeviceID: device.deviceID,
		Sequence: 4, CollectedAt: env.now.Add(3 * time.Second), ClockTrust: v1.ClockTrustReliable,
		Kind: v1.EventKindRemoteEgress, Host: v1.Host{Hostname: "host-phase2", IP: "172.16.50.135"},
		Actor:   &v1.Actor{UID: 967, Username: "tri-model-gw"},
		Process: &v1.Process{PID: 100, Executable: "/usr/sbin/sshd"},
		Attributes: map[string]string{
			"session_id": "user-whitelist-remote", "protocol": "ssh", "remote_ip": "203.0.113.50",
			"remote_port": "51000", "program": "sshd", "account": "tri-model-gw",
			"bytes_out_delta": "2097152", "bytes_out_total": "8388608",
			"file_transfer_confirmed": "true", "transfer_process": "sftp-server",
		},
	}
	ingest(4, remote)

	engine := rules.New(env.store, nil, rules.Config{
		SystemChangeAlerts: false, Now: func() time.Time { return env.now.Add(4 * time.Second) },
	})
	if _, err := engine.Evaluate(t.Context(), env.now.Add(4*time.Second)); err != nil {
		t.Fatal(err)
	}
	cookie := env.login(t)
	resp := perform(t, env.admin, http.MethodGet, "/api/v1/alerts?status=open", nil,
		map[string]string{"Cookie": cookie})
	var alertPage struct {
		Alerts []store.Alert `json:"alerts"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&alertPage); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, alert := range alertPage.Alerts {
		kinds[alert.Kind]++
		if alert.Kind == "external_destination" && alert.Actor == "tri-model-gw" {
			t.Fatalf("whitelisted user external alert was not suppressed: %#v", alert)
		}
	}
	if kinds["external_destination"] != 1 || kinds["content_match"] != 1 || kinds["remote_session_egress"] != 1 {
		t.Fatalf("alert kinds = %#v, alerts=%#v", kinds, alertPage.Alerts)
	}

	resp = perform(t, env.admin, http.MethodGet, "/api/v1/alerts/stream?limit=200", nil,
		map[string]string{"Cookie": cookie})
	var streamBody struct {
		Items []alertStreamItem `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&streamBody); err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, item := range streamBody.Items {
		seen[item.Kind]++
		if item.Kind == "external_destination" && item.Actor == "tri-model-gw" {
			t.Fatalf("whitelisted user external item remained in stream: %#v", item)
		}
	}
	if seen["external_destination"] != 1 || seen["content_match"] != 1 || seen["remote_session_egress"] != 1 {
		t.Fatalf("stream kinds = %#v, items=%#v", seen, streamBody.Items)
	}

	resp = perform(t, env.admin, http.MethodGet, "/api/v1/events", nil, map[string]string{"Cookie": cookie})
	var eventPage struct {
		Events []store.EventRecord `json:"events"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&eventPage); err != nil {
		t.Fatal(err)
	}
	if len(eventPage.Events) != 4 {
		t.Fatalf("raw event count = %d, want 4", len(eventPage.Events))
	}
}
