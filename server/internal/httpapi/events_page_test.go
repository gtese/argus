package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/store"
)

func TestEventsEndpointFiltersKindAndUsesStableCursor(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	deviceID := "0190f5be-6c00-7000-8000-000000000110"
	if err := env.store.CreateEnrollmentToken(ctx, store.EnrollmentToken{
		TokenHash: "event-page-token", ExpiresAt: env.now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.EnrollDevice(ctx, "event-page-token", store.Device{
		ID: deviceID, Hostname: "host", IP: "172.16.50.110", EnrolledAt: env.now,
	}, env.now); err != nil {
		t.Fatal(err)
	}
	events := make([]v1.Event, 0, 6)
	for i := 0; i < 4; i++ {
		events = append(events, v1.Event{
			ID: fmt.Sprintf("0190f5be-6c00-7000-8000-%012d", 300+i), SchemaVersion: v1.SchemaVersion,
			DeviceID: deviceID, Sequence: uint64(i + 1), CollectedAt: env.now.Add(time.Duration(i+30) * time.Second),
			ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindProcessExec,
			Host:    v1.Host{Hostname: "host", IP: "172.16.50.110"},
			Process: &v1.Process{PID: 10 + i, Executable: "/usr/bin/noise"},
		})
	}
	for i := 0; i < 2; i++ {
		events = append(events, v1.Event{
			ID: fmt.Sprintf("0190f5be-6c00-7000-8000-%012d", 100+i), SchemaVersion: v1.SchemaVersion,
			DeviceID: deviceID, Sequence: uint64(5 + i), CollectedAt: env.now.Add(time.Duration(i+10) * time.Second),
			ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindContentMatch,
			Host:    v1.Host{Hostname: "host", IP: "172.16.50.110"},
			Actor:   &v1.Actor{UID: 1000, EUID: 1000, Username: "alice"},
			Process: &v1.Process{PID: 50 + i, Executable: "/usr/bin/curl"},
			Flow:    &v1.Flow{DestinationIP: "8.8.8.8", DestinationPort: 443, Protocol: "tcp"},
			Content: &v1.ContentEvidence{Visibility: v1.VisibilityScanned, RuleIDs: []string{"secret.test"}, ContentType: "credential", MatchCount: 1, MaskedHash: "hmac-sha256:0123456789abcdef"},
		})
	}
	hash, err := v1.ChainHash("", events)
	if err != nil {
		t.Fatal(err)
	}
	batch := v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "0190f5be-6c00-7000-8000-000000000900",
		DeviceID: deviceID, BatchHash: hash, Events: events,
	}
	if _, err := env.store.AcceptBatch(ctx, deviceID, batch, env.now); err != nil {
		t.Fatal(err)
	}
	cookie := env.login(t)

	type page struct {
		Events     []store.EventRecord `json:"events"`
		HasMore    bool                `json:"has_more"`
		NextCursor string              `json:"next_cursor"`
	}
	target := "/api/v1/events?device_id=" + url.QueryEscape(deviceID) + "&kind=content.match&limit=1"
	resp := perform(t, env.admin, http.MethodGet, target, nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first page status = %d", resp.StatusCode)
	}
	var first page
	if err := json.NewDecoder(resp.Body).Decode(&first); err != nil {
		t.Fatal(err)
	}
	if len(first.Events) != 1 || !first.HasMore || first.NextCursor == "" ||
		first.Events[0].Event.ID != events[5].ID || first.Events[0].Event.Kind != v1.EventKindContentMatch {
		t.Fatalf("first page = %#v", first)
	}
	resp = perform(t, env.admin, http.MethodGet, target+"&cursor="+url.QueryEscape(first.NextCursor), nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second page status = %d", resp.StatusCode)
	}
	var second page
	if err := json.NewDecoder(resp.Body).Decode(&second); err != nil {
		t.Fatal(err)
	}
	if len(second.Events) != 1 || second.HasMore || second.Events[0].Event.ID != events[4].ID {
		t.Fatalf("second page = %#v", second)
	}
	for _, invalid := range []string{
		"/api/v1/events?kind=not-valid!",
		"/api/v1/events?cursor=not-base64!",
	} {
		resp = perform(t, env.admin, http.MethodGet, invalid, nil, map[string]string{"Cookie": cookie})
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s status = %d, want 400", invalid, resp.StatusCode)
		}
	}
}
