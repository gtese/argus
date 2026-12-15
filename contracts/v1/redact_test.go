package v1

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestRedactArgsMasksSecretFlagValues(t *testing.T) {
	got := RedactArgs([]string{"tool", "--password=hunter2", "--token", "abc123", "--url", "https://x.test/a?key=secret&x=1"})
	want := []string{"tool", "--password=[REDACTED]", "--token", "[REDACTED]", "--url", "https://x.test/a?key=%5BREDACTED%5D&x=1"}
	if !slices.Equal(got, want) {
		t.Fatalf("RedactArgs() = %#v, want %#v", got, want)
	}
	for _, item := range got {
		if strings.Contains(item, "hunter2") || strings.Contains(item, "abc123") || strings.Contains(item, "secret") {
			t.Fatalf("secret leaked in %#v", got)
		}
	}
}

func TestRedactArgsRedactsPEMBody(t *testing.T) {
	got := RedactArgs([]string{"printf", "-----BEGIN PRIVATE KEY-----", "body", "-----END PRIVATE KEY-----"})
	for _, item := range got {
		if item == "body" {
			t.Fatalf("PEM body leaked: %#v", got)
		}
	}
}

func TestRedactArgsRedactsInlinePEMBody(t *testing.T) {
	const privateKey = "-----BEGIN PRIVATE KEY-----\nBASE64SECRET\n-----END PRIVATE KEY-----"
	got := RedactArgs([]string{"tool", privateKey})

	if strings.Contains(got[1], "BASE64SECRET") {
		t.Fatalf("inline PEM body leaked: %#v", got)
	}
	if !strings.Contains(got[1], "[REDACTED]") {
		t.Fatalf("inline PEM body was not marked redacted: %#v", got)
	}
}

func TestRedactArgsRedactsMultipleInlinePEMBodies(t *testing.T) {
	const privateKeys = "prefix -----BEGIN PRIVATE KEY-----\nSECRET-ONE\n-----END PRIVATE KEY-----\n" +
		"-----BEGIN RSA PRIVATE KEY-----\nSECRET-TWO\n-----END RSA PRIVATE KEY----- suffix"
	got := RedactArgs([]string{"tool", privateKeys})

	for _, secret := range []string{"SECRET-ONE", "SECRET-TWO"} {
		if strings.Contains(got[1], secret) {
			t.Fatalf("inline PEM secret %q leaked: %#v", secret, got[1])
		}
	}
	if count := strings.Count(got[1], "[REDACTED]"); count != 2 {
		t.Fatalf("redacted block count = %d, want 2: %#v", count, got[1])
	}
	if !strings.HasPrefix(got[1], "prefix ") || !strings.HasSuffix(got[1], " suffix") {
		t.Fatalf("non-secret surrounding text changed: %#v", got[1])
	}
}

func TestRedactArgsRedactsSecretAssignmentsEmbeddedInDataArguments(t *testing.T) {
	got := RedactArgs([]string{
		"curl", "--data-binary", "prefix password=ArgusSyntheticSecret2026 suffix",
		`body={"token":"abc123456789"}`,
	})
	for _, item := range got {
		if strings.Contains(item, "ArgusSyntheticSecret2026") || strings.Contains(item, "abc123456789") {
			t.Fatalf("embedded secret leaked: %#v", got)
		}
	}
	if !strings.Contains(got[2], "password=[REDACTED]") || !strings.Contains(got[3], `"token":"[REDACTED]"`) {
		t.Fatalf("unexpected embedded redaction: %#v", got)
	}
}

func TestRedactArgsRedactsPasswordLikeURLQueryNames(t *testing.T) {
	got := RedactArgs([]string{"curl", "https://x.test/a?Password=hunter2&Passphrase=open-sesame&Authorization=Bearer-token&visible=yes"})

	parsed, err := url.Parse(got[1])
	if err != nil {
		t.Fatalf("redacted URL is invalid: %v", err)
	}
	values := parsed.Query()
	for _, name := range []string{"Password", "Passphrase", "Authorization"} {
		if values.Get(name) != "[REDACTED]" {
			t.Fatalf("query %s = %q, want [REDACTED]", name, values.Get(name))
		}
	}
	if values.Get("visible") != "yes" {
		t.Fatalf("non-secret query changed: %q", values.Get("visible"))
	}
	for _, leaked := range []string{"hunter2", "open-sesame", "Bearer-token"} {
		if strings.Contains(got[1], leaked) {
			t.Fatalf("URL secret %q leaked in %q", leaked, got[1])
		}
	}
}

func TestRedactArgsRedactsURLUserinfoCredentials(t *testing.T) {
	got := RedactArgs([]string{
		"https://alice:hunter2@x.test/path?visible=yes",
		"postgres://user:password@db/app",
		"https://TOKEN@github.com/org/repo",
	})

	for i, item := range got {
		for _, leaked := range []string{"alice", "hunter2", "user", "password", "TOKEN"} {
			if strings.Contains(item, leaked) {
				t.Fatalf("URL[%d] secret %q leaked in %q", i, leaked, item)
			}
		}
		parsed, err := url.Parse(item)
		if err != nil {
			t.Fatalf("URL[%d] is invalid after redaction: %v", i, err)
		}
		if parsed.User == nil || parsed.User.Username() != "[REDACTED]" {
			t.Fatalf("URL[%d] userinfo = %#v, want redacted marker", i, parsed.User)
		}
		if _, hasPassword := parsed.User.Password(); hasPassword {
			t.Fatalf("URL[%d] password survived redaction", i)
		}
	}
	if parsed, err := url.Parse(got[0]); err != nil || parsed.Path != "/path" || parsed.Query().Get("visible") != "yes" {
		t.Fatalf("non-secret URL components changed: %q", got[0])
	}
}

func TestRedactArgsRedactsCaseInsensitiveAssignmentsAndCompoundFlags(t *testing.T) {
	got := RedactArgs([]string{
		"env",
		"GitHub_Token=abc123",
		"DATABASE_PASSWORD=dbsecret",
		"PATH=/usr/bin",
		"tool",
		"--access-token=access123",
		"--client-secret",
		"client456",
		"--passphrase",
		"phrase789",
	})
	want := []string{
		"env",
		"GitHub_Token=[REDACTED]",
		"DATABASE_PASSWORD=[REDACTED]",
		"PATH=/usr/bin",
		"tool",
		"--access-token=[REDACTED]",
		"--client-secret",
		"[REDACTED]",
		"--passphrase",
		"[REDACTED]",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("RedactArgs() = %#v, want %#v", got, want)
	}
	for _, leaked := range []string{"abc123", "dbsecret", "access123", "client456", "phrase789"} {
		if strings.Contains(strings.Join(got, " "), leaked) {
			t.Fatalf("secret %q leaked in %#v", leaked, got)
		}
	}
}

func TestRedactArgsRedactsUserFlagPasswordsButKeepsPlainUsernames(t *testing.T) {
	got := RedactArgs([]string{
		"curl", "-u", "alice:hunter2",
		"tool", "--user=alice:open-sesame",
		"other", "--user", "bob:dbpass",
		"plain", "-u", "carol",
	})
	want := []string{
		"curl", "-u", "alice:[REDACTED]",
		"tool", "--user=alice:[REDACTED]",
		"other", "--user", "bob:[REDACTED]",
		"plain", "-u", "carol",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("RedactArgs() = %#v, want %#v", got, want)
	}
	for _, leaked := range []string{"hunter2", "open-sesame", "dbpass"} {
		if strings.Contains(strings.Join(got, " "), leaked) {
			t.Fatalf("password %q leaked in %#v", leaked, got)
		}
	}
}
