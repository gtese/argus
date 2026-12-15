package fingerprint

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func testBundle(t *testing.T) (Bundle, ed25519.PublicKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bundle := Bundle{
		Version: "2026.12.15.1", KeyID: "fp-key-01", Algorithm: Algorithm,
		IssuedAt: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC),
		Digests: []string{
			strings.Repeat("b", 64),
			strings.Repeat("a", 64),
		},
	}
	canonical := canonicalBytes(bundle.Version, bundle.KeyID, bundle.Algorithm, bundle.IssuedAt, bundle.Digests)
	bundle.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, canonical))
	return bundle, publicKey
}

func TestVerifyAcceptsSignedDigestOnlyBundle(t *testing.T) {
	bundle, publicKey := testBundle(t)
	verifier, err := NewVerifier(hex.EncodeToString(publicKey))
	if err != nil {
		t.Fatal(err)
	}
	verifier.now = func() time.Time { return bundle.IssuedAt.Add(time.Hour) }
	normalized, payloadHash, err := verifier.Verify(bundle)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if normalized.Version != bundle.Version || len(normalized.Digests) != 2 || len(payloadHash) != 64 {
		t.Fatalf("unexpected normalized bundle: %+v hash=%s", normalized, payloadHash)
	}
}

func TestVerifyRejectsTamperAndDuplicate(t *testing.T) {
	bundle, publicKey := testBundle(t)
	verifier, err := NewVerifier(base64.StdEncoding.EncodeToString(publicKey))
	if err != nil {
		t.Fatal(err)
	}
	verifier.now = func() time.Time { return bundle.IssuedAt.Add(time.Hour) }
	tampered := bundle
	tampered.Digests = append([]string(nil), bundle.Digests...)
	tampered.Digests[0] = strings.Repeat("c", 64)
	if _, _, err := verifier.Verify(tampered); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("tampered Verify() error = %v", err)
	}
	duplicate := bundle
	duplicate.Digests = []string{bundle.Digests[0], bundle.Digests[0]}
	if _, _, err := verifier.Verify(duplicate); err == nil || !strings.Contains(err.Error(), "duplicated") {
		t.Fatalf("duplicate Verify() error = %v", err)
	}
}

func TestVerifierRejectsNonDigestAndBadPublicKey(t *testing.T) {
	if _, err := NewVerifier("not-a-key"); err == nil {
		t.Fatal("NewVerifier accepted invalid key")
	}
	bundle, publicKey := testBundle(t)
	verifier, _ := NewVerifier(hex.EncodeToString(publicKey))
	verifier.now = func() time.Time { return bundle.IssuedAt.Add(time.Hour) }
	bundle.Digests[0] = "this-is-plaintext-not-a-fingerprint"
	if _, _, err := verifier.Verify(bundle); err == nil || strings.Contains(err.Error(), "plaintext") {
		t.Fatalf("Verify() error = %v, raw input must not be echoed", err)
	}
}

func TestVerifyRejectsInvalidIssuedAt(t *testing.T) {
	bundle, publicKey := testBundle(t)
	verifier, _ := NewVerifier(hex.EncodeToString(publicKey))
	verifier.now = func() time.Time { return bundle.IssuedAt }
	zero := bundle
	zero.IssuedAt = time.Time{}
	if _, _, err := verifier.Verify(zero); err == nil {
		t.Fatal("zero issued_at accepted")
	}
	future := bundle
	future.IssuedAt = bundle.IssuedAt.Add(16 * time.Minute)
	// A future timestamp fails the range check before signature verification.
	if _, _, err := verifier.Verify(future); err == nil || !strings.Contains(err.Error(), "issued_at") {
		t.Fatalf("future issued_at error = %v", err)
	}
}
