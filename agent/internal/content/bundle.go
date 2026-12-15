package content

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	BundleAlgorithm        = "hmac-sha256-cdc-v1"
	BundleCanonicalVersion = "argus-fingerprint-bundle-v1"
	MaxBundleDigests       = 100000
)

var bundleIdentifierRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Bundle is the wire format shared with the control plane. It intentionally
// contains no HMAC key and no plaintext. The key is provisioned separately.
type Bundle struct {
	Version   string    `json:"version"`
	KeyID     string    `json:"key_id"`
	Algorithm string    `json:"algorithm"`
	IssuedAt  time.Time `json:"issued_at"`
	Digests   []string  `json:"digests"`
	Signature string    `json:"signature"`
}

type ImportedBundle struct {
	Version   string
	KeyID     string
	Algorithm string
	IssuedAt  time.Time
	Digests   []string
}

func LoadSignedBundle(path string, publicKey ed25519.PublicKey) (ImportedBundle, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ImportedBundle{}, err
	}
	return ParseSignedBundle(raw, publicKey)
}

func ParseSignedBundle(raw []byte, publicKey ed25519.PublicKey) (ImportedBundle, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return ImportedBundle{}, errors.New("invalid fingerprint signing public key")
	}
	var bundle Bundle
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&bundle); err != nil {
		return ImportedBundle{}, fmt.Errorf("decode fingerprint bundle: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return ImportedBundle{}, errors.New("fingerprint bundle contains trailing data")
	}
	if !bundleIdentifierRE.MatchString(bundle.Version) || !bundleIdentifierRE.MatchString(bundle.KeyID) {
		return ImportedBundle{}, errors.New("version and key_id must be short identifiers")
	}
	if bundle.Algorithm != BundleAlgorithm {
		return ImportedBundle{}, fmt.Errorf("unsupported fingerprint algorithm %q", bundle.Algorithm)
	}
	if bundle.IssuedAt.IsZero() {
		return ImportedBundle{}, errors.New("fingerprint bundle issued_at is required")
	}
	now := time.Now().UTC()
	if bundle.IssuedAt.UTC().Before(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)) ||
		bundle.IssuedAt.UTC().After(now.Add(15*time.Minute)) {
		return ImportedBundle{}, errors.New("fingerprint bundle issued_at is outside the allowed time range")
	}
	if len(bundle.Digests) == 0 || len(bundle.Digests) > MaxBundleDigests {
		return ImportedBundle{}, fmt.Errorf("digest count must be between 1 and %d", MaxBundleDigests)
	}
	seen := make(map[string]struct{}, len(bundle.Digests))
	clean := make([]string, len(bundle.Digests))
	for i, digest := range bundle.Digests {
		if !digestRE.MatchString(digest) {
			return ImportedBundle{}, fmt.Errorf("digests[%d] is not a lowercase SHA-256 digest", i)
		}
		if _, exists := seen[digest]; exists {
			return ImportedBundle{}, fmt.Errorf("digests[%d] is duplicated", i)
		}
		seen[digest] = struct{}{}
		clean[i] = digest
	}
	signature, err := base64.StdEncoding.DecodeString(bundle.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return ImportedBundle{}, errors.New("signature must be base64-encoded Ed25519 bytes")
	}
	canonical := canonicalBundleBytes(bundle.Version, bundle.KeyID, bundle.Algorithm, bundle.IssuedAt, clean)
	if !ed25519.Verify(publicKey, canonical, signature) {
		return ImportedBundle{}, errors.New("fingerprint bundle signature is invalid")
	}
	return ImportedBundle{
		Version: bundle.Version, KeyID: bundle.KeyID, Algorithm: bundle.Algorithm,
		IssuedAt: bundle.IssuedAt.UTC(), Digests: clean,
	}, nil
}

func canonicalBundleBytes(version, keyID, algorithm string, issuedAt time.Time, digests []string) []byte {
	sorted := append([]string(nil), digests...)
	sort.Strings(sorted)
	var b strings.Builder
	for _, line := range []string{
		BundleCanonicalVersion, version, keyID, algorithm,
		issuedAt.UTC().Format(time.RFC3339Nano),
	} {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteString(strings.Join(sorted, "\n"))
	b.WriteByte('\n')
	return []byte(b.String())
}

func (b ImportedBundle) Fingerprints() []Fingerprint {
	out := make([]Fingerprint, 0, len(b.Digests))
	for _, digest := range b.Digests {
		out = append(out, Fingerprint{Digest: digest, Class: "fingerprint"})
	}
	return out
}

func DecodeHMACKey(raw []byte) ([]byte, error) {
	encoded := strings.TrimSpace(string(raw))
	if decoded, err := hex.DecodeString(encoded); err == nil && len(decoded) >= 16 && len(decoded) <= 64 {
		return decoded, nil
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if decoded, err := encoding.DecodeString(encoded); err == nil && len(decoded) >= 16 && len(decoded) <= 64 {
			return decoded, nil
		}
	}
	return nil, errors.New("HMAC key file must contain 16-64 bytes encoded as hex or base64")
}

// CreateSignedHMAC computes the same full HMAC-SHA-256 digest as ChunkDigests.
func CreateSignedHMAC(hmacKey, chunk []byte) string {
	mac := hmac.New(sha256.New, hmacKey)
	_, _ = mac.Write(chunk)
	return hex.EncodeToString(mac.Sum(nil))
}
