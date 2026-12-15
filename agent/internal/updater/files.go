package updater

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	agentArtifact   = "argus-agent"
	serviceArtifact = "argus-agent.service"
	caArtifact      = "tri.local_ca.crt"
)

type artifacts struct {
	agent   []byte
	service []byte
	ca      []byte
}

func verifyArtifact(name string, data []byte, digest string) error {
	if len(data) == 0 || len(data) > MaxArtifactBytes {
		return fmt.Errorf("artifact %s has invalid size", name)
	}
	sum := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), digest) {
		return fmt.Errorf("artifact %s failed SHA-256 verification", name)
	}
	switch name {
	case agentArtifact:
		if len(data) < 4 || string(data[:4]) != "\x7fELF" {
			return errors.New("agent artifact is not an ELF executable")
		}
	case serviceArtifact:
		text := string(data)
		if !strings.Contains(text, "[Unit]") || !strings.Contains(text, "[Service]") ||
			!strings.Contains(text, "ExecStart=") {
			return errors.New("service artifact is not a valid systemd unit")
		}
	case caArtifact:
		block, _ := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return errors.New("CA artifact is not a PEM certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA {
			return errors.New("CA artifact is not a CA certificate")
		}
	default:
		return fmt.Errorf("unsupported artifact %q", name)
	}
	return nil
}

func readRegularFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if info.Size() < 0 || info.Size() > MaxArtifactBytes {
		return nil, fmt.Errorf("%s has invalid size", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, MaxArtifactBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxArtifactBytes {
		return nil, fmt.Errorf("%s exceeds size limit", path)
	}
	return data, nil
}
