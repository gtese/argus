package updater

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	MaxManifestBytes = 1 << 20
	MaxArtifactBytes = 64 << 20
)

type Manifest struct {
	Version       string    `json:"version"`
	OS            string    `json:"os"`
	Arch          string    `json:"arch"`
	PublishedAt   time.Time `json:"published_at"`
	AgentSHA256   string    `json:"agent_sha256"`
	ServiceSHA256 string    `json:"service_sha256"`
	CASHA256      string    `json:"ca_sha256"`
}

type SignedRelease struct {
	Manifest      Manifest
	ManifestBytes []byte
	Signature     []byte
}

func ParseSignedRelease(manifestBytes, signatureText []byte, publicKey ed25519.PublicKey) (SignedRelease, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return SignedRelease{}, errors.New("release public key is invalid")
	}
	if len(manifestBytes) == 0 || len(manifestBytes) > MaxManifestBytes {
		return SignedRelease{}, errors.New("release manifest has invalid size")
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(signatureText)))
	if err != nil || len(signature) != ed25519.SignatureSize {
		return SignedRelease{}, errors.New("release manifest signature is malformed")
	}
	if !ed25519.Verify(publicKey, manifestBytes, signature) {
		return SignedRelease{}, errors.New("release manifest signature is invalid")
	}
	var manifest Manifest
	decoder := json.NewDecoder(strings.NewReader(string(manifestBytes)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return SignedRelease{}, fmt.Errorf("decode release manifest: %w", err)
	}
	if manifest.Version == "" || manifest.OS == "" || manifest.Arch == "" || manifest.PublishedAt.IsZero() {
		return SignedRelease{}, errors.New("release manifest is missing required metadata")
	}
	if manifest.OS != runtime.GOOS || manifest.Arch != runtime.GOARCH {
		return SignedRelease{}, fmt.Errorf("release targets %s/%s, host is %s/%s", manifest.OS, manifest.Arch, runtime.GOOS, runtime.GOARCH)
	}
	for name, digest := range map[string]string{
		"agent": manifest.AgentSHA256, "service": manifest.ServiceSHA256, "ca": manifest.CASHA256,
	} {
		if !isSHA256Hex(digest) {
			return SignedRelease{}, fmt.Errorf("release %s digest is invalid", name)
		}
	}
	return SignedRelease{
		Manifest: manifest, ManifestBytes: append([]byte(nil), manifestBytes...),
		Signature: append([]byte(nil), signature...),
	}, nil
}

func isSHA256Hex(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, char := range value {
		if !((char >= '0' && char <= '9') || (char >= 'a' && char <= 'f') || (char >= 'A' && char <= 'F')) {
			return false
		}
	}
	return true
}

type semVersion struct {
	core [3]uint64
	pre  []string
}

func parseVersion(value string) (semVersion, error) {
	value = strings.TrimSpace(strings.TrimPrefix(value, "v"))
	if index := strings.IndexByte(value, '+'); index >= 0 {
		value = value[:index]
	}
	var pre []string
	if index := strings.IndexByte(value, '-'); index >= 0 {
		pre = strings.Split(value[index+1:], ".")
		value = value[:index]
		if len(pre) == 0 {
			return semVersion{}, errors.New("empty prerelease")
		}
	}
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return semVersion{}, errors.New("version must be MAJOR.MINOR.PATCH")
	}
	var parsed semVersion
	for index, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return semVersion{}, errors.New("invalid numeric version component")
		}
		number, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return semVersion{}, errors.New("invalid numeric version component")
		}
		parsed.core[index] = number
	}
	for _, identifier := range pre {
		if identifier == "" {
			return semVersion{}, errors.New("invalid prerelease identifier")
		}
		for _, char := range identifier {
			if !((char >= '0' && char <= '9') || (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || char == '-') {
				return semVersion{}, errors.New("invalid prerelease identifier")
			}
		}
	}
	parsed.pre = pre
	return parsed, nil
}

func compareVersions(left, right string) (int, error) {
	a, err := parseVersion(left)
	if err != nil {
		return 0, err
	}
	b, err := parseVersion(right)
	if err != nil {
		return 0, err
	}
	for i := 0; i < 3; i++ {
		if a.core[i] < b.core[i] {
			return -1, nil
		}
		if a.core[i] > b.core[i] {
			return 1, nil
		}
	}
	if len(a.pre) == 0 && len(b.pre) == 0 {
		return 0, nil
	}
	if len(a.pre) == 0 {
		return 1, nil
	}
	if len(b.pre) == 0 {
		return -1, nil
	}
	for i := 0; i < len(a.pre) && i < len(b.pre); i++ {
		if a.pre[i] == b.pre[i] {
			continue
		}
		an, aerr := strconv.ParseUint(a.pre[i], 10, 64)
		bn, berr := strconv.ParseUint(b.pre[i], 10, 64)
		switch {
		case aerr == nil && berr == nil:
			if an < bn {
				return -1, nil
			}
			return 1, nil
		case aerr == nil:
			return -1, nil
		case berr == nil:
			return 1, nil
		case a.pre[i] < b.pre[i]:
			return -1, nil
		default:
			return 1, nil
		}
	}
	if len(a.pre) < len(b.pre) {
		return -1, nil
	}
	if len(a.pre) > len(b.pre) {
		return 1, nil
	}
	return 0, nil
}
