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

func TestInferLauncherIsBoundedAndRecognizesSSHInitiators(t *testing.T) {
	scanner, err := NewScanner(ScannerOptions{HMACKey: bytes.Repeat([]byte{0x31}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	collector := NewCollector(scanner, CollectorOptions{})
	cases := []struct {
		payload string
		want    string
	}{
		{"\x00\x00\x00\x0cscp -t /tmp/file", "scp"},
		{"subsystem\x00sftp", "sftp"},
		{"rsync --server -logDtpre.iLsfxC", "rsync"},
		{"git-upload-pack '/repo.git'", "git"},
		{"git-receive-pack '/repo.git'", "git"},
	}
	for i, tc := range cases {
		if got := collector.inferLauncher(100+i, []byte(tc.payload)); got != tc.want {
			t.Fatalf("inferLauncher(%q) = %q, want %q", tc.payload, got, tc.want)
		}
	}
	for pid := 1000; pid < 2500; pid++ {
		collector.inferLauncher(pid, []byte("ordinary ssh traffic"))
	}
	if len(collector.launchers) > 1024 {
		t.Fatalf("launcher cache grew to %d entries", len(collector.launchers))
	}
}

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
		HMACKey:      key,
		Fingerprints: []Fingerprint{{Digest: digest, Class: "chip_rd", Label: "fixture"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	findings := scanner.Scan("pid:3", chunk)
	found := false
	for _, finding := range findings {
		if finding.Class == "fingerprint" && finding.RuleID == "fingerprint.chip-rd" {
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
	digest := CreateSignedHMAC(hmacKey, []byte("fixture"))
	issued := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	bundle := Bundle{
		Version: "v1", KeyID: "key-1", Algorithm: BundleAlgorithm, IssuedAt: issued,
		Digests: []string{digest},
	}
	canonical := canonicalBundleBytes(bundle.Version, bundle.KeyID, bundle.Algorithm, bundle.IssuedAt, bundle.Digests)
	bundle.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, canonical))
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseSignedBundle(raw, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Version != "v1" || len(parsed.Digests) != 1 || len(parsed.Fingerprints()) != 1 {
		t.Fatalf("unexpected bundle: %#v", parsed)
	}
	bundle.Digests[0] = strings.Repeat("0", 64)
	tampered, _ := json.Marshal(bundle)
	if _, err := ParseSignedBundle(tampered, publicKey); err == nil {
		t.Fatal("tampered bundle accepted")
	}
}

func TestChunkDigestsFlushesShortTail(t *testing.T) {
	key := []byte("0123456789abcdef0123456789fedcba")
	data := []byte("short sensitive design fragment")
	digests := ChunkDigests(key, data)
	if len(digests) != 1 || len(digests[0]) != 64 {
		t.Fatalf("ChunkDigests() = %#v", digests)
	}
	scanner, err := NewScanner(ScannerOptions{HMACKey: key, Fingerprints: []Fingerprint{{Digest: digests[0], Class: "fingerprint"}}})
	if err != nil {
		t.Fatal(err)
	}
	if findings := scanner.Scan("short", data); len(findings) != 0 {
		// A short stream is flushed explicitly because an SSL_write call is not
		// necessarily end-of-stream.
		t.Fatalf("unexpected early finding: %#v", findings)
	}
	findings := scanner.CandidateTailFindings("short")
	if len(findings) != 1 || findings[0].RuleID != "fingerprint.fingerprint" {
		t.Fatalf("CandidateTailFindings() = %#v", findings)
	}
}
