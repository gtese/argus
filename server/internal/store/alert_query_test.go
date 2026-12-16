package store

import (
	"context"
	"testing"
	"time"
)

func alertTestTimestamp(minute int) time.Time {
	return time.Date(2026, 12, 16, 10, minute, 0, 0, time.UTC)
}

func seededAlertStore(t *testing.T) *MemoryStore {
	t.Helper()
	memory := NewMemoryStore()
	memory.alerts["11111111-1111-4111-8111-111111111111"] = Alert{
		ID: "11111111-1111-4111-8111-111111111111", Kind: "external_destination", Severity: "critical", Status: "open",
		Title: "external", Message: "old critical", DeviceID: "device-1", Actor: "alice",
		DestinationIP: "203.0.113.10", DestinationPort: 443,
		LastSeenAt: alertTestTimestamp(10), FirstSeenAt: alertTestTimestamp(10),
	}
	memory.alerts["22222222-2222-4222-8222-222222222222"] = Alert{
		ID: "22222222-2222-4222-8222-222222222222", Kind: "content_match", Severity: "high", Status: "open",
		Title: "content", Message: "secret source code", DeviceID: "device-1", Actor: "alice",
		LastSeenAt: alertTestTimestamp(20), FirstSeenAt: alertTestTimestamp(20),
	}
	memory.alerts["33333333-3333-4333-8333-333333333333"] = Alert{
		ID: "33333333-3333-4333-8333-333333333333", Kind: "remote_session_egress", Severity: "high", Status: "closed",
		Title: "rdp", Message: "rdp returned traffic", DeviceID: "device-2", Actor: "bob",
		LastSeenAt: alertTestTimestamp(19), FirstSeenAt: alertTestTimestamp(19),
	}
	memory.alerts["44444444-4444-4444-8444-444444444444"] = Alert{
		ID: "44444444-4444-4444-8444-444444444444", Kind: "browser_external_navigation", Severity: "critical", Status: "acknowledged",
		Title: "browser", Message: "web upload", DeviceID: "device-1", Actor: "alice",
		URL: "https://example.com/upload", LastSeenAt: alertTestTimestamp(18),
		FirstSeenAt: alertTestTimestamp(18),
	}
	for id := range memory.alerts {
		memory.alertOrder = append(memory.alertOrder, id)
	}
	return memory
}

func TestAlertPageFiltersAndFacets(t *testing.T) {
	memory := seededAlertStore(t)
	page, err := memory.ListAlertsPage(context.Background(), AlertQuery{
		Status: "open", Category: "egress", Severity: "critical", Limit: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Alerts) != 1 || page.Alerts[0].ID != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("filtered alerts = %#v", page.Alerts)
	}
	if page.Alerts[0].Category != "egress" {
		t.Fatalf("category = %q", page.Alerts[0].Category)
	}
	if page.Facets.Statuses["open"] != 2 || page.Facets.Statuses["closed"] != 1 ||
		page.Facets.Statuses["acknowledged"] != 1 {
		t.Fatalf("status facets = %#v", page.Facets.Statuses)
	}
	if page.Facets.Categories["egress"] != 2 || page.Facets.Categories["content"] != 0 {
		t.Fatalf("category facets = %#v", page.Facets.Categories)
	}
}

func TestAlertPageCursorIsStableAndOrdersSeverityFirst(t *testing.T) {
	memory := seededAlertStore(t)
	first, err := memory.ListAlertsPage(context.Background(), AlertQuery{Status: "all", Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Alerts) != 2 || first.Alerts[0].ID != "44444444-4444-4444-8444-444444444444" || first.Alerts[1].ID != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("first page = %#v", first.Alerts)
	}
	if !first.HasMore || first.NextCursor == "" {
		t.Fatalf("first page pagination = %#v", first)
	}
	second, err := memory.ListAlertsPage(context.Background(), AlertQuery{
		Status: "all", Limit: 2, Cursor: first.NextCursor,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Alerts) != 2 || second.Alerts[0].ID != "22222222-2222-4222-8222-222222222222" || second.Alerts[1].ID != "33333333-3333-4333-8333-333333333333" {
		t.Fatalf("second page = %#v", second.Alerts)
	}
	if second.HasMore {
		t.Fatalf("second page unexpectedly has more")
	}
}

func TestAlertSearchAndTimeFilter(t *testing.T) {
	memory := seededAlertStore(t)
	from, to := alertTestTimestamp(15), alertTestTimestamp(25)
	page, err := memory.ListAlertsPage(context.Background(), AlertQuery{
		Status: "all", Search: "upload", From: &from, To: &to, Limit: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Alerts) != 1 || page.Alerts[0].ID != "44444444-4444-4444-8444-444444444444" {
		t.Fatalf("search alerts = %#v", page.Alerts)
	}
}

func TestAlertCategoryMapping(t *testing.T) {
	cases := map[string]string{
		"external_destination":        "egress",
		"browser_external_navigation": "egress",
		"remote_session_egress":       "remote_session",
		"content_match":               "content",
		"sudo_account_changed":        "account",
		"firewall_changed":            "host_config",
		"client_offline":              "client",
		"credential_revoked":          "operations",
		"future_kind":                 "other",
	}
	for kind, want := range cases {
		if got := AlertCategory(kind); got != want {
			t.Errorf("AlertCategory(%q) = %q, want %q", kind, got, want)
		}
	}
}
