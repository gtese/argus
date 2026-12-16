package store

import (
	"context"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func browserEvent(deviceID string, sequence uint64, id, rawURL, executable string, at time.Time) v1.Event {
	return v1.Event{
		ID: id, SchemaVersion: v1.SchemaVersion, DeviceID: deviceID, Sequence: sequence,
		CollectedAt: at, ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindBrowserNavigate,
		Host:    v1.Host{Hostname: "host", IP: "172.16.50.135"},
		Actor:   &v1.Actor{Username: "alice", UID: 1000, EUID: 1000},
		Process: &v1.Process{PID: 99, PPID: 1, Executable: executable},
		Attributes: map[string]string{
			"url": rawURL, "browser": "firefox", "source": "browser_extension",
			"tab_id": "7", "window_id": "2", "title": "Example page",
		},
	}
}

func TestParseBrowserNavigationSanitizesURL(t *testing.T) {
	event := browserEvent("0190f5be-6c00-7000-8000-000000000300", 1, "0190f5be-6c00-7000-8000-000000000301",
		"https://alice:secret@Example.COM:8443/docs/report?token=abc123&file=42&password=hunter2#section", "/usr/lib64/firefox/firefox", time.Now())
	navigation, ok := ParseBrowserNavigation(event)
	if !ok {
		t.Fatal("ParseBrowserNavigation() rejected valid HTTPS URL")
	}
	if navigation.Domain != "example.com" || navigation.Port != 8443 {
		t.Fatalf("navigation = %#v", navigation)
	}
	want := "https://example.com:8443/docs/report?file=42&password=%5BREDACTED%5D&token=%5BREDACTED%5D"
	if navigation.URL != want {
		t.Fatalf("URL = %q, want %q", navigation.URL, want)
	}
	for _, forbidden := range []string{"alice", "secret", "abc123", "hunter2", "#section"} {
		if contains(navigation.URL, forbidden) {
			t.Fatalf("sanitized URL contains %q: %s", forbidden, navigation.URL)
		}
	}
	for _, raw := range []string{"file:///etc/passwd", "chrome://settings", "data:text/plain,secret", "https://user:pass@example.com/"} {
		event.Attributes["url"] = raw
		if _, ok := ParseBrowserNavigation(event); ok && raw != "https://user:pass@example.com/" {
			t.Fatalf("ParseBrowserNavigation accepted %q", raw)
		}
	}
}

func TestExternalNetworkAlertIncludesPortAndProgram(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	m := NewMemoryStore()
	deviceID := "0190f5be-6c00-7000-8000-000000000310"
	_ = m.CreateEnrollmentToken(ctx, EnrollmentToken{TokenHash: "browser-token-1", ExpiresAt: now.Add(time.Hour)})
	if _, err := m.EnrollDevice(ctx, "browser-token-1", Device{ID: deviceID, Hostname: "host", IP: "172.16.50.135", EnrolledAt: now}, now); err != nil {
		t.Fatal(err)
	}
	network := networkEvent(deviceID, 1, "0190f5be-6c00-7000-8000-000000000311", "199.232.161.91", "example.com", now)
	network.Process.Executable = "/usr/lib64/firefox/firefox"
	network.Flow.URL = "http://example.com/report?token=abc"
	network.Flow.URLVisibility = v1.VisibilityObserved
	batch := batchFor(t, deviceID, "", "browser-network-1", network)
	if _, err := m.AcceptBatch(ctx, deviceID, batch, now); err != nil {
		t.Fatal(err)
	}
	alerts, err := m.ListAlerts(ctx, "open", 10)
	if err != nil || len(alerts) != 1 {
		t.Fatalf("alerts = %#v, %v", alerts, err)
	}
	alert := alerts[0]
	if alert.DestinationPort != 443 || alert.DestinationDomain != "example.com" ||
		alert.ProgramName != "firefox" || alert.Process != "/usr/lib64/firefox/firefox" ||
		alert.URL != "http://example.com/report?token=%5BREDACTED%5D" {
		t.Fatalf("alert missing fields: %#v", alert)
	}
}

func TestBrowserNavigationEnrichesMatchingExternalAlert(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	m := NewMemoryStore()
	deviceID := "0190f5be-6c00-7000-8000-000000000320"
	_ = m.CreateEnrollmentToken(ctx, EnrollmentToken{TokenHash: "browser-token-2", ExpiresAt: now.Add(time.Hour)})
	if _, err := m.EnrollDevice(ctx, "browser-token-2", Device{ID: deviceID, Hostname: "host", IP: "172.16.50.135", EnrolledAt: now}, now); err != nil {
		t.Fatal(err)
	}
	network := networkEvent(deviceID, 1, "0190f5be-6c00-7000-8000-000000000321", "93.184.216.34", "example.com", now)
	network.Process.Executable = "/usr/lib64/firefox/firefox"
	navigation := browserEvent(deviceID, 2, "0190f5be-6c00-7000-8000-000000000322",
		"https://example.com/account?user=alice&token=secret123#fragment", "/usr/lib64/firefox/firefox", now.Add(5*time.Second))
	batch := batchFor(t, deviceID, "", "browser-correlate-1", network, navigation)
	if _, err := m.AcceptBatch(ctx, deviceID, batch, now.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	alerts, err := m.ListAlerts(ctx, "open", 10)
	if err != nil || len(alerts) != 1 {
		t.Fatalf("alerts = %#v, %v", alerts, err)
	}
	alert := alerts[0]
	if alert.Kind != "external_destination" || alert.URLSource != "browser_extension" ||
		alert.Browser != "firefox" || alert.DestinationPort != 443 || alert.ProgramName != "firefox" ||
		alert.URL != "https://example.com/account?token=%5BREDACTED%5D&user=alice" {
		t.Fatalf("enriched alert = %#v", alert)
	}
	if contains(alert.URL, "secret123") || contains(alert.URL, "#fragment") {
		t.Fatalf("unsafe URL persisted: %s", alert.URL)
	}
}

func TestBrowserNavigationDoesNotCrossUsersOrPrograms(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	m := NewMemoryStore()
	deviceID := "0190f5be-6c00-7000-8000-000000000330"
	_ = m.CreateEnrollmentToken(ctx, EnrollmentToken{TokenHash: "browser-token-3", ExpiresAt: now.Add(time.Hour)})
	if _, err := m.EnrollDevice(ctx, "browser-token-3", Device{ID: deviceID, Hostname: "host", IP: "172.16.50.135", EnrolledAt: now}, now); err != nil {
		t.Fatal(err)
	}
	network := networkEvent(deviceID, 1, "0190f5be-6c00-7000-8000-000000000331", "93.184.216.34", "example.com", now)
	navigation := browserEvent(deviceID, 2, "0190f5be-6c00-7000-8000-000000000332",
		"https://example.com/page", "/usr/lib64/firefox/firefox", now.Add(5*time.Second))
	navigation.Actor.Username = "bob"
	batch := batchFor(t, deviceID, "", "browser-no-cross-user", network, navigation)
	if _, err := m.AcceptBatch(ctx, deviceID, batch, now.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	alerts, err := m.ListAlerts(ctx, "open", 10)
	if err != nil || len(alerts) != 2 {
		t.Fatalf("alerts = %#v, %v", alerts, err)
	}
	for _, alert := range alerts {
		if alert.Actor == "alice" && alert.URL != "" {
			t.Fatalf("bob navigation enriched alice alert: %#v", alert)
		}
	}
}

func contains(value, fragment string) bool {
	for index := 0; index+len(fragment) <= len(value); index++ {
		if value[index:index+len(fragment)] == fragment {
			return true
		}
	}
	return false
}
