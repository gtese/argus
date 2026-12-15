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
