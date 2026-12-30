package httpapi

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/store"
)

func TestRemoteTransferSummaryUsesCompleteSessionAndDeltaAggregates(t *testing.T) {
	env := newTestEnv(t)
	deviceID, _ := enrollGatewayForTest(t, env, store.DeviceRoleAgent, "remote-summary", "172.16.50.131")
	event := func(id string, sequence uint64, at time.Time, session, protocol, account string, delta int) v1.Event {
		return v1.Event{
			ID: id, SchemaVersion: v1.SchemaVersion, DeviceID: deviceID,
			Sequence: sequence, CollectedAt: at, ClockTrust: v1.ClockTrustReliable,
			Kind:    v1.EventKindRemoteEgress,
			Host:    v1.Host{Hostname: "remote-summary", IP: "172.16.50.131"},
			Actor:   &v1.Actor{UID: 1000, Username: account},
			Process: &v1.Process{PID: 42, Executable: "/usr/sbin/sshd"},
			Attributes: map[string]string{
				"session_id": session, "protocol": protocol, "account": account,
				"bytes_out_delta": strconv.Itoa(delta), "transfer_process": "sftp-server",
			},
		}
	}
	events := []v1.Event{
		event("0190f5be-6c00-7000-8000-000000050001", 1, env.now.Add(-2*time.Minute), "ssh-1", "ssh", "alice", 1000),
		event("0190f5be-6c00-7000-8000-000000050002", 2, env.now.Add(-time.Minute), "ssh-1", "ssh", "alice", 2000),
		event("0190f5be-6c00-7000-8000-000000050003", 3, env.now.Add(-30*time.Second), "rdp-1", "rdp", "bob", 500),
	}
	inboundUpload := event("0190f5be-6c00-7000-8000-000000050004", 4, env.now, "upload-1", "ssh", "chenang", 14544)
	inboundUpload.Attributes["transfer_process"] = "rsync"
	inboundUpload.Attributes["transfer_args"] = `["rsync","--server","-logDtpr",".","/data/destination"]`
	events = append(events, inboundUpload)
	hash, err := v1.ChainHash("", events)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.AcceptBatch(t.Context(), deviceID, v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "0190f5be-6c00-7000-8000-000000050101",
		DeviceID: deviceID, BatchHash: hash, Signature: "test", Events: events,
	}, env.now); err != nil {
		t.Fatal(err)
	}
	cookie := env.login(t)
	since := url.QueryEscape(env.now.Add(-24 * time.Hour).Format(time.RFC3339))
	resp := perform(t, env.admin, http.MethodGet,
		"/api/v1/posture/remote-summary?since="+since+"&device_id="+deviceID+"&risk=high",
		nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("remote summary status = %d", resp.StatusCode)
	}
	var summary store.RemoteTransferSummary
	if err := json.NewDecoder(resp.Body).Decode(&summary); err != nil {
		t.Fatal(err)
	}
	if summary.RawEvents != 3 || summary.Sessions != 2 || summary.BytesOutDelta != 3500 ||
		summary.Accounts != 2 || summary.SSHSessions != 1 || summary.RDPSessions != 1 {
		t.Fatalf("remote summary = %#v", summary)
	}
	if len(summary.Activity) != 24 {
		t.Fatalf("activity buckets = %d", len(summary.Activity))
	}
	activityTotal := int64(0)
	for _, bucket := range summary.Activity {
		activityTotal += bucket.Count
	}
	if activityTotal != 3 {
		t.Fatalf("activity total = %d, want 3", activityTotal)
	}

	resp = perform(t, env.admin, http.MethodGet,
		"/api/v1/posture/remote-summary?q=alice", nil, map[string]string{"Cookie": cookie})
	if err := json.NewDecoder(resp.Body).Decode(&summary); err != nil {
		t.Fatal(err)
	}
	if summary.RawEvents != 2 || summary.Sessions != 1 || summary.BytesOutDelta != 3000 {
		t.Fatalf("search summary = %#v", summary)
	}

	resp = perform(t, env.admin, http.MethodGet,
		"/api/v1/posture/remote-summary?risk=medium", nil, map[string]string{"Cookie": cookie})
	if err := json.NewDecoder(resp.Body).Decode(&summary); err != nil {
		t.Fatal(err)
	}
	if summary.RawEvents != 0 || summary.Sessions != 0 || summary.BytesOutDelta != 0 {
		t.Fatalf("medium-risk summary = %#v", summary)
	}
	endpoint := "/api/v1/posture/remote-transfers?"
	for _, tc := range []struct {
		params string
		total  int
		key    string
		volume int64
	}{
		{"since=" + since + "&device_id=" + deviceID + "&risk=high&limit=1&offset=1", 2, "ssh-1", 3000},
		{"sort=bytes&min_bytes=3000&max_bytes=3000&account=ALICE&process=sftp&protocol=ssh", 1, "ssh-1", 3000},
		{"group=account&q=alice", 1, "alice", 3000},
		{"group=protocol&sort=bytes", 2, "ssh", 3000},
		{"group=event&session=ssh-1&min_bytes=3000", 2, events[1].ID, 2000},
		{"risk=medium", 0, "", 0},
		{"target=missing", 0, "", 0},
	} {
		resp := perform(t, env.admin, http.MethodGet, endpoint+tc.params, nil, map[string]string{"Cookie": cookie})
		var page store.RemotePage
		if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&page) != nil || page.Total != tc.total || page.Items == nil ||
			(tc.total > 0 && (len(page.Items) == 0 || page.Items[0].Key != tc.key || page.Items[0].Bytes != tc.volume)) {
			t.Errorf("%s: %d %+v", tc.params, resp.StatusCode, page)
		}
	}
	for _, params := range []string{"limit=0", "limit=101", "offset=-1", "group=event", "group=bad", "max_bytes=-1", "min_bytes=100&max_bytes=1", "sort=bogus", "until=bad", "since=bad", "device_id=invalid"} {
		if resp := perform(t, env.admin, http.MethodGet, endpoint+params, nil, map[string]string{"Cookie": cookie}); resp.StatusCode != 400 {
			t.Errorf("%s got %d", params, resp.StatusCode)
		}
	}
	if resp := perform(t, env.admin, http.MethodGet, endpoint, nil, nil); resp.StatusCode != 401 {
		t.Fatal(resp.StatusCode)
	}

}
