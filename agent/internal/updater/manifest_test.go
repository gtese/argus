package updater

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"runtime"
	"testing"
	"time"
)

func TestParseSignedReleaseVerifiesExactBytes(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manifest := Manifest{
		Version: "1.2.3", OS: runtime.GOOS, Arch: runtime.GOARCH,
		PublishedAt:   time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC),
		AgentSHA256:   string(make([]byte, 0)) + repeatHex("a"),
		ServiceSHA256: repeatHex("b"), CASHA256: repeatHex("c"),
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(privateKey, raw)
	parsed, err := ParseSignedRelease(raw, []byte(base64.StdEncoding.EncodeToString(signature)), publicKey)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Manifest.Version != manifest.Version {
		t.Fatalf("version = %q", parsed.Manifest.Version)
	}
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-2] = ' '
	if _, err := ParseSignedRelease(tampered, []byte(base64.StdEncoding.EncodeToString(signature)), publicKey); err == nil {
		t.Fatal("tampered manifest accepted")
	}
}

func TestParseSignedReleaseRejectsUnknownFieldsAndWrongPlatform(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(raw []byte) []byte {
		return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, raw)))
	}
	wrongPlatform := []byte(`{"version":"1.0.0","os":"plan9","arch":"mips","published_at":"2026-12-15T10:00:00Z","agent_sha256":"` + repeatHex("a") + `","service_sha256":"` + repeatHex("b") + `","ca_sha256":"` + repeatHex("c") + `"}`)
	if _, err := ParseSignedRelease(wrongPlatform, sign(wrongPlatform), publicKey); err == nil {
		t.Fatal("wrong platform accepted")
	}
	unknown := []byte(`{"version":"1.0.0","os":"` + runtime.GOOS + `","arch":"` + runtime.GOARCH + `","published_at":"2026-12-15T10:00:00Z","agent_sha256":"` + repeatHex("a") + `","service_sha256":"` + repeatHex("b") + `","ca_sha256":"` + repeatHex("c") + `","extra":true}`)
	if _, err := ParseSignedRelease(unknown, sign(unknown), publicKey); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestParseSignedReleaseRejectsTrailingJSONAndFuturePublication(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manifest := Manifest{
		Version: "1.2.3", OS: runtime.GOOS, Arch: runtime.GOARCH,
		PublishedAt: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC),
		AgentSHA256: repeatHex("a"), ServiceSHA256: repeatHex("b"), CASHA256: repeatHex("c"),
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	trailing := append(append([]byte(nil), raw...), []byte(` {"second":true}`)...)
	if _, err := ParseSignedRelease(
		trailing,
		[]byte(base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, trailing))),
		publicKey,
	); err == nil {
		t.Fatal("trailing JSON accepted")
	}
	manifest.PublishedAt = time.Now().UTC().Add(2 * time.Hour)
	future, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSignedRelease(
		future,
		[]byte(base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, future))),
		publicKey,
	); err == nil {
		t.Fatal("future-dated release accepted")
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		left, right string
		want        int
	}{
		{"1.0.0", "1.0.0", 0}, {"1.2.0", "1.1.9", 1}, {"v2.0.0", "1.99.99", 1},
		{"1.0.0-alpha.1", "1.0.0-alpha.beta", -1}, {"1.0.0-alpha.2", "1.0.0-alpha.10", -1},
		{"1.0.0-rc.1", "1.0.0", -1},
	}
	for _, test := range cases {
		got, err := compareVersions(test.left, test.right)
		if err != nil {
			t.Fatalf("compare %s %s: %v", test.left, test.right, err)
		}
		if got != test.want {
			t.Fatalf("compare(%s,%s) = %d, want %d", test.left, test.right, got, test.want)
		}
	}
	for _, invalid := range []string{"", "1.2", "../../bin", "1.02.3", "1.2.3/evil"} {
		if _, err := parseVersion(invalid); err == nil {
			t.Fatalf("invalid version %q accepted", invalid)
		}
	}
}

func repeatHex(value string) string {
	result := ""
	for len(result) < 64 {
		result += value
	}
	return result[:64]
}
