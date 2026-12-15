package content

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"math/bits"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	DefaultMaxStreams    = 1024
	DefaultStreamTTL     = 10 * time.Minute
	DefaultTailBytes     = 2048
	defaultCDCWindow     = 32
	defaultCDCMinChunk   = 64
	defaultCDCMaxChunk   = 1024
	defaultCDCMask       = uint32(127)
	defaultMaxMatchesRun = 32
)

type Rule struct {
	ID    string
	Class string
	RE    *regexp.Regexp
}

type Finding struct {
	RuleID     string
	Class      string
	MaskedHash string
	Count      int
}

type ScannerOptions struct {
	HMACKey      []byte
	Fingerprints []Fingerprint
	MaxStreams   int
	StreamTTL    time.Duration
	Now          func() time.Time
}

type Scanner struct {
	key          []byte
	rules        []Rule
	fingerprints map[string]Fingerprint
	maxStreams   int
	ttl          time.Duration
	now          func() time.Time
	mu           sync.Mutex
	streams      map[string]*streamState
}

type streamState struct {
	tail       []byte
	cdcBuf     []byte
	cdcHash    uint32
	cdcWindow  [defaultCDCWindow]byte
	cdcPos     int
	cdcFilled  int
	lastDigest string
	updated    time.Time
}

func NewScanner(options ScannerOptions) (*Scanner, error) {
	if len(options.HMACKey) < 16 {
		return nil, ErrWeakKey
	}
	if options.MaxStreams <= 0 {
		options.MaxStreams = DefaultMaxStreams
	}
	if options.StreamTTL <= 0 {
		options.StreamTTL = DefaultStreamTTL
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	s := &Scanner{
		key:          append([]byte(nil), options.HMACKey...),
		rules:        builtinRules(),
		fingerprints: make(map[string]Fingerprint, len(options.Fingerprints)),
		maxStreams:   options.MaxStreams,
		ttl:          options.StreamTTL,
		now:          options.Now,
		streams:      make(map[string]*streamState),
	}
	for _, fp := range options.Fingerprints {
		if err := fp.Validate(); err != nil {
			return nil, err
		}
		s.fingerprints[fp.Digest] = fp
	}
	return s, nil
}

func builtinRules() []Rule {
	return []Rule{
		{ID: "cred.openai-key", Class: "credential", RE: regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`)},
		{ID: "cred.github-token", Class: "credential", RE: regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b`)},
		{ID: "cred.aws-access-key", Class: "credential", RE: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
		{ID: "cred.private-key", Class: "private_key", RE: regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)},
		{ID: "cred.password-assignment", Class: "credential", RE: regexp.MustCompile(`(?i)(?:password|passwd|pwd)\s*[:=]\s*["']?[^\s"']{8,}`)},
		{ID: "code.source-indicator", Class: "source_code", RE: regexp.MustCompile(`(?m)(?:^package\s+[a-z][a-z0-9_]*|^def\s+[a-zA-Z_]\w*\s*\(|^#include\s+<|^func\s+[A-Za-z_]\w*\s*\(|^class\s+[A-Za-z_]\w*)`)},
		{ID: "chip.rtl-indicator", Class: "chip_rd", RE: regexp.MustCompile(`(?im)(?:always_ff|always_comb|endmodule|\bmodule\s+[A-Za-z_]\w*\s*\(|\btapeout\b|GDSII)`)},
	}
}

func (s *Scanner) Scan(streamID string, data []byte) []Finding {
	if len(data) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	s.expire(now)
	state := s.streams[streamID]
	if state == nil {
		state = &streamState{updated: now}
		s.streams[streamID] = state
	}
	state.updated = now
	scanInput := make([]byte, 0, len(state.tail)+len(data))
	scanInput = append(scanInput, state.tail...)
	scanInput = append(scanInput, data...)
	findings := make([]Finding, 0, 4)
	for _, rule := range s.rules {
		indices := rule.RE.FindAllIndex(scanInput, defaultMaxMatchesRun)
		if len(indices) == 0 {
			continue
		}
		digest := s.maskedDigest(scanInput[indices[0][0]:indices[0][1]])
		findings = append(findings, Finding{
			RuleID: rule.ID, Class: rule.Class, MaskedHash: digest, Count: len(indices),
		})
	}
	findings = append(findings, s.scanFingerprints(state, data)...)
	if len(state.tail) == 0 {
		state.tail = append([]byte(nil), data...)
	} else {
		state.tail = append(state.tail, data...)
	}
	if len(state.tail) > DefaultTailBytes {
		start := len(state.tail) - DefaultTailBytes
		copy(state.tail, state.tail[start:])
		for i := DefaultTailBytes; i < len(state.tail); i++ {
			state.tail[i] = 0
		}
		state.tail = state.tail[:DefaultTailBytes]
	}
	if len(s.streams) > s.maxStreams {
		s.evictOldest()
	}
	zeroBytes(scanInput)
	return mergeFindings(findings)
}

func (s *Scanner) scanFingerprints(state *streamState, data []byte) []Finding {
	if len(s.fingerprints) == 0 {
		return nil
	}
	findings := make([]Finding, 0, 1)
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
		digest := s.chunkDigest(state.cdcBuf)
		if fp, ok := s.fingerprints[digest]; ok {
			findings = append(findings, Finding{
				RuleID: fingerprintRuleID(fp.Class), Class: "fingerprint",
				MaskedHash: digest[:16], Count: 1,
			})
			state.lastDigest = digest[:16]
		}
		state.cdcBuf = state.cdcBuf[:0]
		state.cdcHash = 0
		state.cdcPos = 0
		state.cdcFilled = 0
	}
	return findings
}

func cdcTable(b byte) uint32 {
	return table32[b]
}

func fingerprintRuleID(class string) string {
	class = strings.ReplaceAll(class, "_", "-")
	class = strings.ReplaceAll(class, " ", "-")
	return "fingerprint." + class
}

var table32 = func() [256]uint32 {
	var t [256]uint32
	x := uint32(0x9e3779b9)
	for i := range t {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		t[i] = x * 0x85ebca6b
	}
	return t
}()

func (s *Scanner) maskedDigest(data []byte) string {
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

func (s *Scanner) chunkDigest(data []byte) string {
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

// FlushStream closes the current content-defined chunk for a stream and
// returns any tail fingerprint match. It is called when a stream becomes
// inactive, allowing small files and final short tails to match the same
// algorithm used by ChunkDigests.
func (s *Scanner) FlushStream(streamID string) []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.streams[streamID]
	if state == nil || len(state.cdcBuf) == 0 || len(s.fingerprints) == 0 {
		return nil
	}
	digest := s.chunkDigest(state.cdcBuf)
	zeroBytes(state.cdcBuf)
	state.cdcBuf = state.cdcBuf[:0]
	state.cdcHash, state.cdcPos, state.cdcFilled = 0, 0, 0
	if fp, ok := s.fingerprints[digest]; ok {
		return []Finding{{
			RuleID: fingerprintRuleID(fp.Class), Class: "fingerprint",
			MaskedHash: digest[:16], Count: 1,
		}}
	}
	return nil
}

// CandidateTailFindings tests the current unfinished CDC tail without
// consuming it. The collector invokes this at an SSL_write/transport call
// boundary, allowing the final tail digest from ChunkDigests to match even
// when the stream continues later.
func (s *Scanner) CandidateTailFindings(streamID string) []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.streams[streamID]
	if state == nil || len(state.cdcBuf) == 0 || len(s.fingerprints) == 0 {
		return nil
	}
	digest := s.chunkDigest(state.cdcBuf)
	if fp, ok := s.fingerprints[digest]; ok {
		return []Finding{{
			RuleID: fingerprintRuleID(fp.Class), Class: "fingerprint",
			MaskedHash: digest[:16], Count: 1,
		}}
	}
	return nil
}

// Reset securely clears all buffered stream fragments and fingerprint rules.
func (s *Scanner) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, state := range s.streams {
		if state != nil {
			zeroStream(state)
		}
		delete(s.streams, id)
	}
	for digest := range s.fingerprints {
		delete(s.fingerprints, digest)
	}
	zeroBytes(s.key)
	s.key = nil
}

func (s *Scanner) expire(now time.Time) {
	for id, state := range s.streams {
		if state == nil || now.Sub(state.updated) > s.ttl {
			if state != nil {
				zeroStream(state)
			}
			delete(s.streams, id)
		}
	}
}

func (s *Scanner) evictOldest() {
	for len(s.streams) > s.maxStreams {
		for id := range s.streams {
			if state := s.streams[id]; state != nil {
				zeroStream(state)
			}
			delete(s.streams, id)
			break
		}
	}
}

func zeroStream(state *streamState) {
	zeroBytes(state.tail)
	zeroBytes(state.cdcBuf)
	zeroBytes(state.cdcWindow[:])
	state.tail = nil
	state.cdcBuf = nil
}

func mergeFindings(findings []Finding) []Finding {
	if len(findings) < 2 {
		return findings
	}
	merged := make([]Finding, 0, len(findings))
	index := make(map[string]int, len(findings))
	for _, finding := range findings {
		key := finding.RuleID + "|" + finding.MaskedHash
		if pos, ok := index[key]; ok {
			merged[pos].Count += finding.Count
			continue
		}
		index[key] = len(merged)
		finding.RuleID = strings.TrimSpace(finding.RuleID)
		merged = append(merged, finding)
	}
	return merged
}
