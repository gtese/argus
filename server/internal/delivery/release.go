package delivery

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type Release struct {
	Version         string          `json:"version"`
	OS              string          `json:"os"`
	Arch            string          `json:"arch"`
	PublishedAt     time.Time       `json:"published_at"`
	ReleaseSequence uint64          `json:"release_sequence,omitempty"`
	AgentSHA256     string          `json:"agent_sha256"`
	ServiceSHA256   string          `json:"service_sha256"`
	CASHA256        string          `json:"ca_sha256"`
	Rollback        *RollbackIntent `json:"rollback,omitempty"`
}

type RollbackIntent struct {
	FromVersion string `json:"from_version"`
	ToVersion   string `json:"to_version"`
}

type Package struct {
	Release          Release
	Agent            []byte
	Service          []byte
	CACert           []byte
	ReleasePublicKey []byte
	Directory        string
	Manifest         []byte
	SignatureBase64  string
	ArtifactSHA256   map[string]string
}

var releaseVersionPattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$`)

func LoadRelease(directory, publicKey string) (*Package, error) {
	if strings.TrimSpace(directory) == "" {
		return nil, errors.New("release directory is not configured")
	}
	if strings.TrimSpace(publicKey) == "" {
		return nil, errors.New("release public key is not configured")
	}
	key, err := decodePublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	manifestBytes, err := os.ReadFile(filepath.Join(directory, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("read release manifest: %w", err)
	}
	sigText, err := os.ReadFile(filepath.Join(directory, "manifest.sig"))
	if err != nil {
		return nil, fmt.Errorf("read release signature: %w", err)
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigText)))
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(key, manifestBytes, signature) {
		return nil, errors.New("release manifest signature is invalid")
	}
	var release Release
	decoder := json.NewDecoder(strings.NewReader(string(manifestBytes)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&release); err != nil {
		return nil, fmt.Errorf("decode release manifest: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, errors.New("release manifest must contain exactly one JSON object")
	}
	if release.OS != "linux" || release.Arch != "amd64" ||
		!releaseVersionPattern.MatchString(release.Version) || release.PublishedAt.IsZero() {
		return nil, errors.New("release manifest has unsupported platform or metadata")
	}
	signatureText := strings.TrimSpace(string(sigText))
	pkg := &Package{
		Release: release, Directory: directory,
		// Transfer the configured trust anchor so a freshly deployed host can
		// verify future signed updates without a separate operator step.
		ReleasePublicKey: []byte(hex.EncodeToString(key) + "\n"),
		Manifest:         append([]byte(nil), manifestBytes...),
		SignatureBase64:  signatureText,
		ArtifactSHA256: map[string]string{
			"argus-agent":         release.AgentSHA256,
			"argus-agent.service": release.ServiceSHA256,
			"tri.local_ca.crt":    release.CASHA256,
		},
	}
	files := []struct {
		name   string
		digest string
		target *[]byte
	}{
		{"argus-agent", release.AgentSHA256, &pkg.Agent},
		{"argus-agent.service", release.ServiceSHA256, &pkg.Service},
		{"tri.local_ca.crt", release.CASHA256, &pkg.CACert},
	}
	for _, file := range files {
		data, readErr := os.ReadFile(filepath.Join(directory, file.name))
		if readErr != nil {
			return nil, fmt.Errorf("read release file %s: %w", file.name, readErr)
		}
		if len(data) == 0 || len(data) > 64<<20 {
			return nil, fmt.Errorf("release file %s has invalid size", file.name)
		}
		sum := sha256.Sum256(data)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), file.digest) {
			return nil, fmt.Errorf("release file %s failed SHA-256 verification", file.name)
		}
		*file.target = data
	}
	return pkg, nil
}

// Artifact returns an allowlisted file from the release that was validated
// when LoadRelease ran. It never reads from disk again.
func (p *Package) Artifact(name string) ([]byte, bool) {
	if p == nil {
		return nil, false
	}
	var data []byte
	switch name {
	case "argus-agent":
		data = p.Agent
	case "argus-agent.service":
		data = p.Service
	case "tri.local_ca.crt":
		data = p.CACert
	default:
		return nil, false
	}
	return append([]byte(nil), data...), true
}

func decodePublicKey(raw string) (ed25519.PublicKey, error) {
	raw = strings.TrimSpace(raw)
	var decoded []byte
	var err error
	if len(raw) == 64 {
		decoded, err = hex.DecodeString(raw)
	} else {
		decoded, err = base64.StdEncoding.DecodeString(raw)
	}
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil, errors.New("release public key must be 32 bytes as hex or base64")
	}
	return ed25519.PublicKey(decoded), nil
}

// SignRelease hashes the three release artifacts, writes manifest.json, and
// writes a detached Ed25519 signature over those exact manifest bytes.
func SignRelease(directory, version, privateKeyText string) error {
	return SignReleaseWithOptions(directory, version, privateKeyText, 0, nil)
}

func SignReleaseWithOptions(directory, version, privateKeyText string, sequence uint64, rollback *RollbackIntent) error {
	version = strings.TrimSpace(version)
	if !releaseVersionPattern.MatchString(version) {
		return errors.New("version must be a bounded ASCII version identifier")
	}
	privateKey, err := decodePrivateKey(privateKeyText)
	if err != nil {
		return err
	}
	readHash := func(name string) ([]byte, string, error) {
		data, readErr := os.ReadFile(filepath.Join(directory, name))
		if readErr != nil {
			return nil, "", fmt.Errorf("read %s: %w", name, readErr)
		}
		if len(data) == 0 || len(data) > 64<<20 {
			return nil, "", fmt.Errorf("%s has invalid size", name)
		}
		sum := sha256.Sum256(data)
		return data, hex.EncodeToString(sum[:]), nil
	}
	_, agentHash, err := readHash("argus-agent")
	if err != nil {
		return err
	}
	_, serviceHash, err := readHash("argus-agent.service")
	if err != nil {
		return err
	}
	_, caHash, err := readHash("tri.local_ca.crt")
	if err != nil {
		return err
	}
	release := Release{
		Version: version, OS: "linux", Arch: "amd64",
		PublishedAt: time.Now().UTC(), ReleaseSequence: sequence,
		AgentSHA256:   agentHash,
		ServiceSHA256: serviceHash, CASHA256: caHash,
		Rollback: rollback,
	}
	manifest, err := json.MarshalIndent(release, "", "  ")
	if err != nil {
		return err
	}
	signature := ed25519.Sign(privateKey, manifest)
	if err := os.WriteFile(filepath.Join(directory, "manifest.json"), manifest, 0600); err != nil {
		return err
	}
	return os.WriteFile(
		filepath.Join(directory, "manifest.sig"),
		[]byte(base64.StdEncoding.EncodeToString(signature)+"\n"), 0600,
	)
}

func decodePrivateKey(raw string) (ed25519.PrivateKey, error) {
	raw = strings.TrimSpace(raw)
	var decoded []byte
	var err error
	if len(raw) == 64 || len(raw) == 128 {
		decoded, err = hex.DecodeString(raw)
	} else {
		decoded, err = base64.StdEncoding.DecodeString(raw)
	}
	if err != nil {
		return nil, errors.New("release private key is not valid hex or base64")
	}
	switch len(decoded) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(decoded), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(decoded), nil
	default:
		return nil, errors.New("release private key must be a 32-byte seed or 64-byte private key")
	}
}
