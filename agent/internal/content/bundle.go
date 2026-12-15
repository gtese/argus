package content

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

const BundleSchemaVersion = "1"

type signedBundleContent struct {
	SchemaVersion string        `json:"schema_version"`
	BundleID      string        `json:"bundle_id"`
	Version       uint64        `json:"version"`
	KeyID         string        `json:"key_id"`
	HMACKey       string        `json:"hmac_key"`
	Entries       []Fingerprint `json:"entries"`
}

type SignedBundle struct {
	SchemaVersion string        `json:"schema_version"`
	BundleID      string        `json:"bundle_id"`
	Version       uint64        `json:"version"`
	KeyID         string        `json:"key_id"`
	HMACKey       string        `json:"hmac_key"`
	Entries       []Fingerprint `json:"entries"`
	Signature     string        `json:"signature"`
}

type ImportedBundle struct {
	BundleID string
	Version  uint64
	KeyID    string
	HMACKey  []byte
	Entries  []Fingerprint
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
	var bundle SignedBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return ImportedBundle{}, fmt.Errorf("decode fingerprint bundle: %w", err)
	}
	if bundle.SchemaVersion != BundleSchemaVersion {
		return ImportedBundle{}, fmt.Errorf("unsupported bundle schema_version %q", bundle.SchemaVersion)
	}
	if bundle.BundleID == "" || len(bundle.BundleID) > 128 || bundle.KeyID == "" || len(bundle.KeyID) > 128 {
		return ImportedBundle{}, errors.New("bundle ID and key ID are required and bounded")
	}
	if len(bundle.Entries) == 0 || len(bundle.Entries) > 100000 {
		return ImportedBundle{}, errors.New("fingerprint entry count is outside bounds")
	}
	signature, err := base64.StdEncoding.DecodeString(bundle.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return ImportedBundle{}, errors.New("invalid fingerprint bundle signature encoding")
	}
	content := signedBundleContent{
		SchemaVersion: bundle.SchemaVersion,
		BundleID:      bundle.BundleID,
		Version:       bundle.Version,
		KeyID:         bundle.KeyID,
		HMACKey:       bundle.HMACKey,
		Entries:       bundle.Entries,
	}
	canonical, err := json.Marshal(content)
	if err != nil {
		return ImportedBundle{}, err
	}
	if !ed25519.Verify(publicKey, canonical, signature) {
		return ImportedBundle{}, errors.New("fingerprint bundle signature verification failed")
	}
	hmacKey, err := base64.StdEncoding.DecodeString(bundle.HMACKey)
	if err != nil || len(hmacKey) < 16 || len(hmacKey) > 64 {
		return ImportedBundle{}, errors.New("fingerprint HMAC key must decode to 16-64 bytes")
	}
	for _, entry := range bundle.Entries {
		if err := entry.Validate(); err != nil {
			return ImportedBundle{}, err
		}
	}
	return ImportedBundle{
		BundleID: bundle.BundleID, Version: bundle.Version, KeyID: bundle.KeyID,
		HMACKey: append([]byte(nil), hmacKey...), Entries: append([]Fingerprint(nil), bundle.Entries...),
	}, nil
}

// CreateSignedHMAC computes a keyed fingerprint without retaining the input.
// This helper is intended for the offline data-owner side and tests.
func CreateSignedHMAC(hmacKey, chunk []byte) string {
	mac := hmac.New(sha256.New, hmacKey)
	_, _ = mac.Write(chunk)
	return "hmac:" + hex.EncodeToString(mac.Sum(nil)[:8])
}
