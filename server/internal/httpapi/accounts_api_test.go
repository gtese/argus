package httpapi

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/store"
)

func TestAccountDirectoryAPIStoresResolvedLocalAndADAccounts(t *testing.T) {
	env := newTestEnv(t)
	device := enrollTestDevice(t, env)
	first := v1.Event{
		ID: uniqueTestID(7001), SchemaVersion: v1.SchemaVersion, DeviceID: device.deviceID,
		Sequence: 1, CollectedAt: env.now, ClockTrust: v1.ClockTrustReliable,
		Kind: v1.EventKindProcessExec, Host: v1.Host{Hostname: "host-phase2", IP: "172.16.50.135"},
		Actor:   &v1.Actor{UID: 1423602104, EUID: 1423602104, Username: "uid:1423602104"},
		Process: &v1.Process{PID: 200, PPID: 1, Executable: "/usr/bin/scp"},
	}
	firstBatch := signedBatch(t, device.key, device.deviceID, "", 1, first.ID, first)
	ingest := func(batch v1.Batch) {
		t.Helper()
		resp := perform(t, env.agent, http.MethodPost, "/agent/v1/events", batch, device.agentHeaders)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("ingest status = %d", resp.StatusCode)
		}
	}
	ingest(firstBatch)

	resolved := first
	resolved.ID = uniqueTestID(7002)
	resolved.Sequence = 2
	resolved.Actor = &v1.Actor{
		UID: 1423602104, EUID: 1423602104, Username: "linyiyao", AccountSource: store.AccountSourceAD,
	}
	resolvedBatch := signedBatch(t, device.key, device.deviceID, firstBatch.BatchHash, 2, resolved.ID, resolved)
	ingest(resolvedBatch)

	root := resolved
	root.ID = uniqueTestID(7003)
	root.Sequence = 3
	root.Actor = &v1.Actor{UID: 0, EUID: 0, Username: "root", AccountSource: store.AccountSourceLocal}
	rootBatch := signedBatch(t, device.key, device.deviceID, resolvedBatch.BatchHash, 3, root.ID, root)
	ingest(rootBatch)

	resp := perform(t, env.admin, http.MethodGet, "/api/v1/accounts", nil, map[string]string{"Cookie": device.cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list accounts status = %d", resp.StatusCode)
	}
	var listed struct {
		Accounts []store.Account `json:"accounts"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Accounts) != 2 {
		t.Fatalf("accounts = %#v", listed.Accounts)
	}
	var ad *store.Account
	for i := range listed.Accounts {
		if listed.Accounts[i].UID == 1423602104 {
			ad = &listed.Accounts[i]
		}
	}
	if ad == nil || ad.Username != "linyiyao" || ad.AccountSource != store.AccountSourceAD ||
		ad.DeviceID != device.deviceID || ad.Hostname != "host-phase2" {
		t.Fatalf("AD account = %#v", ad)
	}

	filterURL := "/api/v1/accounts?source=ad&device_id=" + url.QueryEscape(device.deviceID) + "&q=linyiyao"
	resp = perform(t, env.admin, http.MethodGet, filterURL, nil, map[string]string{"Cookie": device.cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("filtered accounts status = %d", resp.StatusCode)
	}
	listed.Accounts = nil
	if err := json.NewDecoder(resp.Body).Decode(&listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Accounts) != 1 || listed.Accounts[0].UID != 1423602104 {
		t.Fatalf("filtered accounts = %#v", listed.Accounts)
	}

	resp = perform(t, env.admin, http.MethodGet, "/api/v1/accounts?source=local&q=uid:0", nil,
		map[string]string{"Cookie": device.cookie})
	listed.Accounts = nil
	if err := json.NewDecoder(resp.Body).Decode(&listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Accounts) != 1 || listed.Accounts[0].Username != "root" ||
		listed.Accounts[0].AccountSource != store.AccountSourceLocal {
		t.Fatalf("local accounts = %#v", listed.Accounts)
	}

	seedAlertForCenter(t, env, store.Alert{
		Kind: "external_destination", Severity: "high", Title: "External destination observed",
		DeviceID: device.deviceID, Actor: "uid:1423602104", DestinationIP: "199.232.161.91",
	}, env.now)
	resp = perform(t, env.admin, http.MethodGet, "/api/v1/alerts?status=all", nil,
		map[string]string{"Cookie": device.cookie})
	var alerts store.AlertPage
	if err := json.NewDecoder(resp.Body).Decode(&alerts); err != nil {
		t.Fatal(err)
	}
	if len(alerts.Alerts) != 1 || alerts.Alerts[0].Actor != "linyiyao" ||
		alerts.Alerts[0].ActorAccountSource != store.AccountSourceAD {
		t.Fatalf("resolved alert actor = %#v", alerts.Alerts)
	}

	for _, target := range []string{
		"/api/v1/accounts?source=domain-controller",
		"/api/v1/accounts?device_id=not-a-uuid",
		"/api/v1/accounts?q=" + strings.Repeat("x", 129),
	} {
		resp = perform(t, env.admin, http.MethodGet, target, nil, map[string]string{"Cookie": device.cookie})
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s status = %d, want 400", target, resp.StatusCode)
		}
	}
}
