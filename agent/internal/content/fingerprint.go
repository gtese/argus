package content

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"regexp"
)

var (
	ErrWeakKey = errors.New("content key must be at least 16 bytes")
	digestRE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Fingerprint struct {
	Digest string `json:"digest"`
	Class  string `json:"class"`
	Label  string `json:"label,omitempty"`
}

func (f Fingerprint) Validate() error {
	if !digestRE.MatchString(f.Digest) {
		return fmt.Errorf("invalid fingerprint digest format")
	}
	if !validContentClass(f.Class) {
		return fmt.Errorf("unsupported fingerprint class %q", f.Class)
	}
	if len(f.Label) > 128 {
		return fmt.Errorf("fingerprint label is too long")
	}
	return nil
}

func validContentClass(class string) bool {
	switch class {
	case "credential", "private_key", "source_code", "chip_rd", "fingerprint":
		return true
	default:
		return false
	}
}

func (s *Scanner) MaskedDigest(data []byte) string { return s.maskedDigest(data) }

// ChunkDigests applies the same bounded content-defined chunking used by the
// scanner. Data owners can run it offline and publish only the returned
// keyed digests; plaintext never enters the bundle.
func ChunkDigests(hmacKey, data []byte) []string {
	state := &streamState{}
	defer zeroStream(state)
	digests := make([]string, 0, len(data)/defaultCDCMinChunk+1)
	for _, b := range data {
		old := byte(0)
		haveOld := state.cdcFilled >= defaultCDCWindow
		if haveOld {
			old = state.cdcWindow[state.cdcPos]
		}
		state.cdcWindow[state.cdcPos] = b
		state.cdcPos = (state.cdcPos + 1) % defaultCDCWindow
		if !haveOld {
			state.cdcFilled++
		}
		state.cdcHash = bits.RotateLeft32(state.cdcHash, 1)
		if haveOld {
			state.cdcHash ^= cdcTable(old)
		}
		state.cdcHash ^= cdcTable(b)
		state.cdcBuf = append(state.cdcBuf, b)
		if len(state.cdcBuf) < defaultCDCMinChunk {
			continue
		}
		boundary := state.cdcHash&defaultCDCMask == 0
		if !boundary && len(state.cdcBuf) < defaultCDCMaxChunk {
			continue
		}
		mac := hmac.New(sha256.New, hmacKey)
		_, _ = mac.Write(state.cdcBuf)
		digests = append(digests, hex.EncodeToString(mac.Sum(nil)))
		state.cdcBuf = state.cdcBuf[:0]
		state.cdcHash = 0
		state.cdcPos = 0
		state.cdcFilled = 0
	}
	if len(state.cdcBuf) > 0 {
		mac := hmac.New(sha256.New, hmacKey)
		_, _ = mac.Write(state.cdcBuf)
		digests = append(digests, hex.EncodeToString(mac.Sum(nil)))
	}
	return digests
}
