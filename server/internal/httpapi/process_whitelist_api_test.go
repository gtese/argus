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

func TestProcessWhitelistManagementAPIAndAudit(t *testing.T) {
	env := newTestEnv(t)
	resp := perform(t, env.admin, http.MethodGet, "/api/v1/process-whitelist", nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list status = %d, want 401", resp.StatusCode)
	}
	cookie := env.login(t)
	resp = perform(t, env.admin, http.MethodGet, "/api/v1/process-whitelist", nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list status = %d", resp.StatusCode)
	}
	var listed struct {
		Entries []store.ProcessWhitelistEntry `json:"entries"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Entries) != 1 || listed.Entries[0].Executable != "/usr/sbin/chronyd" || !listed.Entries[0].Enabled {
		t.Fatalf("default process whitelist = %#v", listed.Entries)
	}

	invalidPaths := []string{
		"", "chronyd", "usr/sbin/chronyd", "/", "/usr/sbin/*", "/usr/sbin/chronyd?",
		"/usr/sbin/../bin/curl", "/usr/sbin/./chronyd", "/usr/sbin//chronyd",
		"/usr/sbin/chronyd/", "/usr/sbin/chronyd ", " /usr/sbin/chronyd",
		"/usr/sbin/chron\x01yd", "/" + strings.Repeat("a", 4096),
	}
	for _, executable := range invalidPaths {
		resp := perform(t, env.admin, http.MethodPost, "/api/v1/process-whitelist", map[string]any{
			"executable": executable, "reason": "invalid test",
		}, map[string]string{"Cookie": cookie})
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("executable %q status = %d, want 400", executable, resp.StatusCode)
		}
	}
	resp = perform(t, env.admin, http.MethodPost, "/api/v1/process-whitelist", map[string]any{
		"executable": "/usr/sbin/chronyd", "reason": "duplicate",
	}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate status = %d, want 409", resp.StatusCode)
	}
	resp = perform(t, env.admin, http.MethodPost, "/api/v1/process-whitelist", map[string]any{
		"executable": "/usr/sbin/dnsmasq", "label": " DNS ", "reason": " ",
	}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing reason status = %d, want 400", resp.StatusCode)
	}

	resp = perform(t, env.admin, http.MethodPost, "/api/v1/process-whitelist", map[string]any{
		"executable": "/usr/sbin/dnsmasq", "label": " DNS forwarder ", "reason": " host service ",
	}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create status = %d, body=%s", resp.StatusCode, readBody(t, resp))
	}
	var created store.ProcessWhitelistEntry
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	if created.ID == "" || created.Executable != "/usr/sbin/dnsmasq" || created.Label != "DNS forwarder" ||
		created.Reason != "host service" || !created.Enabled || created.CreatedBy != "admin" ||
		!created.CreatedAt.Equal(env.now) {
		t.Fatalf("created entry = %#v", created)
	}
	resp = perform(t, env.admin, http.MethodPost, "/api/v1/process-whitelist", map[string]any{
		"executable": "/usr/sbin/dnsmasq", "reason": "duplicate",
	}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate custom status = %d, want 409", resp.StatusCode)
	}
	resp = perform(t, env.admin, http.MethodPost, "/api/v1/process-whitelist", map[string]any{
		"executable": "/usr/sbin/disabled-daemon", "label": "paused", "reason": "policy test", "enabled": false,
	}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create disabled status = %d", resp.StatusCode)
	}
	var disabled store.ProcessWhitelistEntry
	if err := json.NewDecoder(resp.Body).Decode(&disabled); err != nil {
		t.Fatal(err)
	}
	if disabled.Enabled {
		t.Fatalf("explicit disabled flag was ignored: %#v", disabled)
	}

	resp = perform(t, env.admin, http.MethodDelete, "/api/v1/process-whitelist/not-a-uuid",
		map[string]any{"reason": "bad id"}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid id status = %d, want 400", resp.StatusCode)
	}
	resp = perform(t, env.admin, http.MethodDelete, "/api/v1/process-whitelist/"+created.ID,
		map[string]any{"reason": "  "}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("delete without reason status = %d, want 400", resp.StatusCode)
	}
	resp = perform(t, env.admin, http.MethodDelete, "/api/v1/process-whitelist/"+created.ID,
		map[string]any{"reason": " CHG-2026-010 rotate service "}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete status = %d", resp.StatusCode)
	}
	resp = perform(t, env.admin, http.MethodDelete, "/api/v1/process-whitelist/"+created.ID,
		map[string]any{"reason": "already removed"}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("second delete status = %d, want 404", resp.StatusCode)
	}

	resp = perform(t, env.admin, http.MethodGet, "/api/v1/process-whitelist", nil, map[string]string{"Cookie": cookie})
	if err := json.NewDecoder(resp.Body).Decode(&listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Entries) != 2 {
		t.Fatalf("entries after delete = %#v", listed.Entries)
	}
	for _, entry := range listed.Entries {
		if entry.ID == created.ID {
			t.Fatalf("deleted entry remains listed: %#v", entry)
		}
	}

	var createAudit, deleteAudit bool
	for _, audit := range env.store.Audits() {
		switch audit.Action {
		case "process_whitelist.create":
			if audit.Actor == "admin" && audit.Target == created.ID && audit.Result == "allowed" &&
				audit.Details["executable"] == "/usr/sbin/dnsmasq" && audit.Details["reason"] == "host service" &&
				audit.Details["auth_method"] == "local" {
				createAudit = true
			}
		case "process_whitelist.delete":
			if audit.Actor == "admin" && audit.Target == created.ID && audit.Result == "allowed" &&
				audit.Details["executable"] == "/usr/sbin/dnsmasq" &&
				audit.Details["reason"] == "CHG-2026-010 rotate service" &&
				audit.Details["auth_method"] == "local" {
				deleteAudit = true
			}
		}
	}
	if !createAudit || !deleteAudit {
		t.Fatalf("process whitelist audits missing: create=%v delete=%v audits=%#v",
			createAudit, deleteAudit, env.store.Audits())
	}
}

func externalNetworkEvent(deviceID string, sequence uint64, id, executable string, at time.Time) v1.Event {
	return v1.Event{
		ID: id, SchemaVersion: v1.SchemaVersion, DeviceID: deviceID, Sequence: sequence,
		CollectedAt: at, ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindNetworkConnect,
		Host:    v1.Host{Hostname: "host-phase2", IP: "172.16.50.135"},
		Actor:   &v1.Actor{UID: 1000, EUID: 1000, Username: "alice"},
		Process: &v1.Process{PID: 70, PPID: 1, Executable: executable},
		Flow: &v1.Flow{
			SourceIP: "172.16.50.135", DestinationIP: "199.232.161.91", DestinationPort: 443,
			Protocol: "tcp", Domain: "example.com", DomainSource: "sni",
			DomainVisibility: v1.VisibilityKnown,
		},
	}
}

func TestChronydWhitelistSuppressesOnlyMatchingExternalAlerts(t *testing.T) {
	env := newTestEnv(t)
	device := enrollTestDevice(t, env)

	chronyd := externalNetworkEvent(device.deviceID, 1, uniqueTestID(801), "/usr/sbin/chronyd", env.now)
	batch := signedBatch(t, device.key, device.deviceID, "", 1, chronyd.ID+"-batch", chronyd)
	resp := perform(t, env.agent, http.MethodPost, "/agent/v1/events", batch, device.agentHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("chronyd ingest status = %d", resp.StatusCode)
	}

	curl := externalNetworkEvent(device.deviceID, 2, uniqueTestID(802), "/usr/bin/curl", env.now.Add(time.Second))
	curlBatch := signedBatch(t, device.key, device.deviceID, batch.BatchHash, 2, curl.ID+"-batch", curl)
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/events", curlBatch, device.agentHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("curl ingest status = %d", resp.StatusCode)
	}

	helper := externalNetworkEvent(device.deviceID, 3, uniqueTestID(803), "/usr/sbin/chronyd-helper", env.now.Add(2*time.Second))
	helperBatch := signedBatch(t, device.key, device.deviceID, curlBatch.BatchHash, 3, helper.ID+"-batch", helper)
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/events", helperBatch, device.agentHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("helper ingest status = %d", resp.StatusCode)
	}

	content := contentMatchEvent(device.deviceID, 4, env.now.Add(3*time.Second), false)
	content.ID = uniqueTestID(804)
	content.Process.Executable = "/usr/sbin/chronyd"
	contentBatch := signedBatch(t, device.key, device.deviceID, helperBatch.BatchHash, 4, content.ID+"-batch", content)
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/events", contentBatch, device.agentHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("chronyd content ingest status = %d", resp.StatusCode)
	}

	resp = perform(t, env.admin, http.MethodGet, "/api/v1/alerts?status=open", nil, map[string]string{"Cookie": device.cookie})
	var alertPage struct {
		Alerts []store.Alert `json:"alerts"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&alertPage); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, alert := range alertPage.Alerts {
		kinds[alert.Kind]++
		if alert.Kind == "external_destination" && alert.Process == "/usr/sbin/chronyd" {
			t.Fatalf("chronyd external alert was not suppressed: %#v", alert)
		}
	}
	if kinds["external_destination"] != 2 || kinds["content_match"] != 1 {
		t.Fatalf("alert kinds after whitelisting = %#v, alerts=%#v", kinds, alertPage.Alerts)
	}

	resp = perform(t, env.admin, http.MethodGet, "/api/v1/events", nil, map[string]string{"Cookie": device.cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list events status = %d", resp.StatusCode)
	}
	var eventPage struct {
		Events []store.EventRecord `json:"events"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&eventPage); err != nil {
		t.Fatal(err)
	}
	if len(eventPage.Events) != 4 {
		t.Fatalf("stored event count = %d, want 4", len(eventPage.Events))
	}
	foundChronyd := false
	for _, record := range eventPage.Events {
		if record.Event.ID == chronyd.ID {
			foundChronyd = record.Event.Process != nil && record.Event.Process.Executable == "/usr/sbin/chronyd"
		}
	}
	if !foundChronyd {
		t.Fatal("whitelisted chronyd raw network event is not searchable")
	}

	// Remote-session return traffic is generated by the rule engine and must
	// remain alertable even when the process is present in the whitelist.
	remote := v1.Event{
		ID: uniqueTestID(805), SchemaVersion: v1.SchemaVersion, DeviceID: device.deviceID,
		Sequence: 5, CollectedAt: env.now.Add(4 * time.Second), ClockTrust: v1.ClockTrustReliable,
		Kind: v1.EventKindRemoteEgress, Host: v1.Host{Hostname: "host-phase2", IP: "172.16.50.135"},
		Process: &v1.Process{PID: 88, PPID: 1, Executable: "/usr/sbin/chronyd"},
		Attributes: map[string]string{
			"session_id": "whitelist-remote", "protocol": "ssh", "remote_ip": "203.0.113.50",
			"remote_port": "51000", "program": "sshd", "account": "alice",
			"bytes_out_delta": "2097152", "bytes_out_total": "8388608",
			"file_transfer_confirmed": "true", "transfer_process": "sftp-server",
			"content_visibility": "unsupported",
		},
	}
	remoteBatch := signedBatch(t, device.key, device.deviceID, contentBatch.BatchHash, 5, remote.ID+"-batch", remote)
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/events", remoteBatch, device.agentHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("remote session ingest status = %d", resp.StatusCode)
	}
	engine := rules.New(env.store, nil, rules.Config{
		SystemChangeAlerts: false, Now: func() time.Time { return env.now.Add(5 * time.Second) },
	})
	evaluated, err := engine.Evaluate(t.Context(), env.now.Add(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	foundRemote := false
	for _, alert := range evaluated {
		if alert.Kind == "remote_session_egress" && alert.Process == "/usr/sbin/chronyd" {
			foundRemote = true
		}
	}
	if !foundRemote {
		t.Fatalf("process whitelist suppressed remote-session egress: %#v", evaluated)
	}
}
