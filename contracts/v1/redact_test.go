package v1

import (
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
