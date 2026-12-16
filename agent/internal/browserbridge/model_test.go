package browserbridge

import (
	"strings"
	"testing"
	"time"

	"github.com/gtese/argus/agent/internal/identity"
	v1 "github.com/gtese/argus/contracts/v1"
)

func TestSanitizeURLPreservesPathAndNonsecretQueryWhileRedactingSecrets(t *testing.T) {
	got, host, err := SanitizeURL(
		"https://alice:hunter2@Example.COM:443/files/report.pdf?Token=abc123&file=42&keep=yes#secret-fragment",
	)
	if err != nil {
		t.Fatal(err)
	}
	if host != "example.com" {
		t.Fatalf("host = %q", host)
	}
	want := "https://example.com/files/report.pdf?Token=%5BREDACTED%5D&file=42&keep=yes"
	if got != want {
		t.Fatalf("sanitized URL = %q, want %q", got, want)
	}
	if strings.Contains(got, "hunter2") || strings.Contains(got, "abc123") || strings.Contains(got, "secret-fragment") {
		t.Fatalf("secret survived sanitization: %s", got)
	}
}

func TestSanitizeURLRejectsUnsafeOrUnsupportedInput(t *testing.T) {
	for _, raw := range []string{
		"javascript:alert(1)",
		"file:///etc/passwd",
		"https://example.com/\r\nHeader: value",
		"https:///missing-host",
		strings.Repeat("a", MaxURLBytes+1),
	} {
		if _, _, err := SanitizeURL(raw); err == nil {
			t.Fatalf("SanitizeURL(%q) succeeded", raw)
		}
	}
}

func TestBuildEventUsesKernelPeerUIDAndSafeEvidence(t *testing.T) {
	now := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)
	event, err := BuildEvent(Message{
		Version: ProtocolVersion, Type: "navigation",
		URL:   "https://example.com/path?x=1&token=secret",
		Title: "Example page", Browser: "Firefox",
		TabID: 7, WindowID: 2, Transition: "link", Source: "webNavigation",
	}, 4242, EventOptions{
		DeviceID: "device-1", Hostname: "host-1", IP: "192.168.9.20",
		Now: func() time.Time { return now }, ClockTrust: v1.ClockTrustReliable,
	})
	if err != nil {
		t.Fatal(err)
	}
	if event.Kind != v1.EventKindBrowserNavigate || event.Actor == nil || event.Actor.UID != 4242 {
		t.Fatalf("unexpected event identity: %+v", event)
	}
	if event.Attributes["url"] != "https://example.com/path?token=%5BREDACTED%5D&x=1" {
		t.Fatalf("url attribute = %q", event.Attributes["url"])
	}
	if event.Attributes["browser"] != "firefox" || event.Attributes["url_source"] != "browser_extension" {
		t.Fatalf("missing browser evidence: %#v", event.Attributes)
	}
	if event.Attributes["peer_uid"] != "4242" || strings.Contains(event.Attributes["url"], "secret") {
		t.Fatalf("unsafe attributes: %#v", event.Attributes)
	}
}

type fixedAccountLookup struct {
	account identity.Account
}

func (f fixedAccountLookup) ResolveUID(uint32) identity.Account {
	return f.account
}

func (f fixedAccountLookup) ResolveUsername(string) identity.Account {
	return f.account
}

func TestBuildEventResolvesKernelUIDInsteadOfTrustingUsernameHint(t *testing.T) {
	now := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)
	event, err := BuildEvent(Message{
		Version: ProtocolVersion, Type: "navigation",
		URL: "https://example.com/upload", Browser: "Chrome",
		Username: "spoofed",
	}, 1423602104, EventOptions{
		DeviceID: "device-1", Hostname: "host-1", IP: "172.16.50.135",
		Now: func() time.Time { return now }, ClockTrust: v1.ClockTrustReliable,
		Accounts: fixedAccountLookup{account: identity.Account{
			UID: 1423602104, Username: "linyiyao", Source: identity.SourceAD, Known: true,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if event.Actor.Username != "linyiyao" || event.Actor.AccountSource != identity.SourceAD {
		t.Fatalf("resolved actor = %+v", event.Actor)
	}
	if _, leaked := event.Attributes["username_hint"]; leaked {
		t.Fatal("untrusted extension username hint was retained as account evidence")
	}
}

func TestRateLimiterIsPerUIDAndRefills(t *testing.T) {
	now := time.Unix(100, 0)
	limiter := newRateLimiter(2, 2, func() time.Time { return now })
	if !limiter.Allow(1) || !limiter.Allow(1) {
		t.Fatal("initial burst was rejected")
	}
	if limiter.Allow(1) {
		t.Fatal("burst beyond limit was accepted")
	}
	if !limiter.Allow(2) {
		t.Fatal("independent UID was rate limited")
	}
	now = now.Add(500 * time.Millisecond)
	if !limiter.Allow(1) {
		t.Fatal("token did not refill")
	}
}
