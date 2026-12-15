package content

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestScannerFindsSecretsAcrossChunkBoundaryWithoutReturningContent(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	scanner, err := NewScanner(ScannerOptions{HMACKey: key, Now: func() time.Time { return time.Unix(100, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	if findings := scanner.Scan("pid:1", []byte("prefix password=")); len(findings) != 0 {
		t.Fatalf("unexpected early findings: %#v", findings)
	}
	findings := scanner.Scan("pid:1", []byte("VerySecret123 suffix"))
	if len(findings) != 1 || findings[0].RuleID != "cred.password-assignment" {
		t.Fatalf("findings = %#v", findings)
	}
	if len(findings[0].MaskedHash) != 16 || strings.Contains(findings[0].MaskedHash, "VerySecret") {
		t.Fatalf("unsafe digest %q", findings[0].MaskedHash)
	}
}

func TestScannerFindsPrivateKeyAndChipIndicators(t *testing.T) {
	scanner, err := NewScanner(ScannerOptions{HMACKey: bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("-----BEGIN PRIVATE KEY-----\nnot-a-key\nmodule top(input clk); always_ff @(posedge clk) endmodule")
	findings := scanner.Scan("pid:2", data)
	seen := map[string]bool{}
	for _, finding := range findings {
		seen[finding.RuleID] = true
	}
	if !seen["cred.private-key"] || !seen["chip.rtl-indicator"] {
		t.Fatalf("findings = %#v", findings)
	}
}

func TestScannerMatchesKeyedContentDefinedChunk(t *testing.T) {
	key := []byte("0123456789abcdef0123456789fedcba")
	chunk := bytes.Repeat([]byte("x"), defaultCDCMaxChunk)
	digests := ChunkDigests(key, chunk)
	if len(digests) == 0 {
		t.Fatal("fixture produced no chunks")
	}
	digest := digests[0]
	scanner, err := NewScanner(ScannerOptions{
		HMACKey: key,
		Fingerprints: []Fingerprint{{Digest: digest, Class: "chip_rd", Label: "fixture"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	findings := scanner.Scan("pid:3", chunk)
	found := false
	for _, finding := range findings {
		if finding.Class == "chip_rd" && finding.RuleID == "fingerprint.chip_rd" {
			found = true
		}
	}
	if !found {
		t.Fatalf("fingerprint not found: %#v", findings)
	}
	if CreateSignedHMAC(key, append(chunk, '!')) == digest {
		t.Fatal("digest did not change with content")
	}
}

func TestSignedBundleVerificationAndTamperDetection(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hmacKey := []byte("bundle-hmac-key-0123456789abcdef")
	content := signedBundleContent{
		SchemaVersion: BundleSchemaVersion,
		BundleID:      "bundle-1",
		Version:       1,
		KeyID:         "key-1",
		HMACKey:       base64.StdEncoding.EncodeToString(hmacKey),
		Entries: []Fingerprint{{
			Digest: CreateSignedHMAC(hmacKey, []byte("fixture")), Class: "source_code", Label: "fixture",
		}},
	}
	canonical, err := json.Marshal(content)
	if err != nil {
		t.Fatal(err)
	}
	bundle := SignedBundle{
		SchemaVersion: content.SchemaVersion, BundleID: content.BundleID, Version: content.Version,
		KeyID: content.KeyID, HMACKey: content.HMACKey, Entries: content.Entries,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, canonical)),
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseSignedBundle(raw, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.BundleID != "bundle-1" || len(parsed.Entries) != 1 {
		t.Fatalf("unexpected bundle: %#v", parsed)
	}
	bundle.Entries[0].Class = "credential"
	tampered, _ := json.Marshal(bundle)
	if _, err := ParseSignedBundle(tampered, publicKey); err == nil {
		t.Fatal("tampered bundle accepted")
	}
}
