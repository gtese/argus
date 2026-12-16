package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/gtese/argus/server/internal/store"
)

func seedAlertForCenter(t *testing.T, env *testEnv, candidate store.Alert, now time.Time) store.Alert {
	t.Helper()
	candidate.DedupeKey = candidate.Kind + "\x00" + candidate.Actor + "\x00" + candidate.DeviceID
	alert, err := env.store.UpsertAlert(context.Background(), candidate, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	return alert
}

func TestAlertCenterFiltersFacetsAndPaginationAPI(t *testing.T) {
	env := newTestEnv(t)
	cookie := env.login(t)
	base := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	seedAlertForCenter(t, env, store.Alert{
		Kind: "external_destination", Severity: "critical", Title: "external", Message: "upload to outside",
		DeviceID: "11111111-1111-4111-8111-111111111111", Actor: "alice",
		DestinationIP: "203.0.113.10", DestinationDomain: "example.com", DestinationPort: 443,
	}, base)
	seedAlertForCenter(t, env, store.Alert{
		Kind: "remote_session_egress", Severity: "high", Title: "rdp", Message: "returned screen traffic",
		DeviceID: "22222222-2222-4222-8222-222222222222", Actor: "bob",
		DestinationIP: "192.0.2.20", DestinationPort: 3389,
	}, base.Add(time.Minute))
	closed := seedAlertForCenter(t, env, store.Alert{
		Kind: "content_match", Severity: "high", Title: "content", Message: "source code match",
		DeviceID: "11111111-1111-4111-8111-111111111111", Actor: "alice",
	}, base.Add(2*time.Minute))
	if _, err := env.store.CloseAlert(context.Background(), closed.ID, "admin", "test", base.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}

	resp := perform(t, env.admin, http.MethodGet,
		"/api/v1/alerts?status=all&category=egress&severity=critical&q=example&limit=1",
		nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	var page store.AlertPage
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		t.Fatal(err)
	}
	if len(page.Alerts) != 1 || page.Alerts[0].Category != "egress" {
		t.Fatalf("alerts = %#v", page.Alerts)
	}
	if page.Facets.Categories["external_destination"] != 0 {
		t.Fatalf("unexpected raw-kind category facet: %#v", page.Facets.Categories)
	}
	if page.Facets.Statuses["open"] != 1 || page.Facets.Statuses["closed"] != 0 {
		t.Fatalf("status facets = %#v", page.Facets.Statuses)
	}
	if len(page.Facets.Devices) == 0 {
		t.Fatal("device facets are empty")
	}

	resp = perform(t, env.admin, http.MethodGet, "/api/v1/alerts?status=open&limit=1",
		nil, map[string]string{"Cookie": cookie})
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		t.Fatal(err)
	}
	if len(page.Alerts) != 1 || !page.HasMore || page.NextCursor == "" {
		t.Fatalf("first page = %#v", page)
	}
	firstID := page.Alerts[0].ID
	resp = perform(t, env.admin, http.MethodGet,
		"/api/v1/alerts?status=open&limit=10&cursor="+page.NextCursor,
		nil, map[string]string{"Cookie": cookie})
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		t.Fatal(err)
	}
	for _, alert := range page.Alerts {
		if alert.ID == firstID {
			t.Fatalf("cursor returned duplicate alert %s", firstID)
		}
	}
}

func TestAlertCenterRejectsInvalidFilters(t *testing.T) {
	env := newTestEnv(t)
	cookie := env.login(t)
	paths := []string{
		"/api/v1/alerts?category=unknown",
		"/api/v1/alerts?severity=urgent",
		"/api/v1/alerts?device_id=not-a-uuid",
		"/api/v1/alerts?from=yesterday",
		"/api/v1/alerts?from=2026-12-16T11:00:00Z&to=2026-12-16T10:00:00Z",
		"/api/v1/alerts?cursor=not-a-cursor",
	}
	for _, path := range paths {
		resp := perform(t, env.admin, http.MethodGet, path, nil, map[string]string{"Cookie": cookie})
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s status = %d, want 400", path, resp.StatusCode)
		}
	}
}
