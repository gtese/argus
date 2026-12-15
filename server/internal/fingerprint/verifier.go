package fingerprint

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	Algorithm        = "hmac-sha256-cdc-v1"
	MaxDigests       = 100000
	CanonicalVersion = "argus-fingerprint-bundle-v1"
)

var (
	identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	digestPattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Bundle struct {
	Version   string    `json:"version"`
	KeyID     string    `json:"key_id"`
	Algorithm string    `json:"algorithm"`
	IssuedAt  time.Time `json:"issued_at"`
	Digests   []string  `json:"digests"`
	Signature string    `json:"signature"`
}

type Verifier struct {
	publicKey ed25519.PublicKey
	now       func() time.Time
}

func NewVerifier(encoded string) (*Verifier, error) {
	publicKey, err := parsePublicKey(encoded)
	if err != nil {
		return nil, err
	}
	return &Verifier{publicKey: publicKey, now: time.Now}, nil
}

func parsePublicKey(encoded string) (ed25519.PublicKey, error) {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return nil, errors.New("fingerprint public key is required")
	}
	if raw, err := hex.DecodeString(encoded); err == nil && len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(raw), nil
	}
	for _, decode := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err := decode.DecodeString(encoded); err == nil && len(raw) == ed25519.PublicKeySize {
			return ed25519.PublicKey(raw), nil
		}
	}
	return nil, errors.New("fingerprint public key must encode exactly 32 bytes as hex or base64")
}

// Verify checks the signature over a deterministic canonical representation.
// Digests are sorted in the canonical form, but the original bundle order is
// preserved in the returned normalized bundle.
func (v *Verifier) Verify(bundle Bundle) (normalized Bundle, payloadSHA256 string, err error) {
	if !identifierPattern.MatchString(bundle.Version) || !identifierPattern.MatchString(bundle.KeyID) {
		return Bundle{}, "", errors.New("version and key_id must be short identifiers")
	}
	if bundle.Algorithm != Algorithm {
		return Bundle{}, "", fmt.Errorf("unsupported algorithm %q", bundle.Algorithm)
	}
	now := time.Now
	if v.now != nil {
		now = v.now
	}
	current := now().UTC()
	if bundle.IssuedAt.IsZero() || bundle.IssuedAt.UTC().Before(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)) ||
		bundle.IssuedAt.UTC().After(current.Add(15*time.Minute)) {
		return Bundle{}, "", errors.New("issued_at is outside the allowed time range")
	}
	if len(bundle.Digests) == 0 || len(bundle.Digests) > MaxDigests {
		return Bundle{}, "", fmt.Errorf("digest count must be between 1 and %d", MaxDigests)
	}
	unique := make(map[string]struct{}, len(bundle.Digests))
	clean := make([]string, len(bundle.Digests))
	for i, digest := range bundle.Digests {
		if !digestPattern.MatchString(digest) {
			return Bundle{}, "", fmt.Errorf("digests[%d] is not a lowercase SHA-256 digest", i)
		}
		if _, exists := unique[digest]; exists {
			return Bundle{}, "", fmt.Errorf("digests[%d] is duplicated", i)
		}
		unique[digest] = struct{}{}
		clean[i] = digest
	}
	signature, err := base64.StdEncoding.DecodeString(bundle.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return Bundle{}, "", errors.New("signature must be base64-encoded Ed25519 bytes")
	}
	canonical := canonicalBytes(bundle.Version, bundle.KeyID, bundle.Algorithm, bundle.IssuedAt, clean)
	if !ed25519.Verify(v.publicKey, canonical, signature) {
		return Bundle{}, "", errors.New("fingerprint bundle signature is invalid")
	}
	sum := sha256.Sum256(canonical)
	bundle.Digests = clean
	bundle.IssuedAt = bundle.IssuedAt.UTC()
	return bundle, hex.EncodeToString(sum[:]), nil
}

func canonicalBytes(version, keyID, algorithm string, issuedAt time.Time, digests []string) []byte {
	sorted := append([]string(nil), digests...)
	sort.Strings(sorted)
	var b strings.Builder
	lines := []string{
		CanonicalVersion, version, keyID, algorithm,
		issuedAt.UTC().Format(time.RFC3339Nano),
	}
	for _, line := range lines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteString(strings.Join(sorted, "\n"))
	b.WriteByte('\n')
	return []byte(b.String())
}
