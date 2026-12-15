package v1

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

func CanonicalJSON(v any) ([]byte, error) {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}

func EventDigest(event Event) (string, error) {
	raw, err := CanonicalJSON(event)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func ChainHash(previous string, events []Event) (string, error) {
	if previous != "" && (len(strings.TrimSpace(previous)) != 64 || !isHex(previous)) {
		return "", fmt.Errorf("previous chain hash must be 64 hex characters")
	}
	h := sha256.New()
	if _, err := io.WriteString(h, previous); err != nil {
		return "", err
	}
	for _, event := range events {
		digest, err := EventDigest(event)
		if err != nil {
			return "", err
		}
		if _, err := io.WriteString(h, "\n"+digest); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isHex(value string) bool {
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return true
}
