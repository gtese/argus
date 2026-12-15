package archive

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/gtese/argus/server/internal/store"
)

const (
	magic          = "ARGUSARC"
	formatVersion  = 1
	nonceSize      = 12
	headerSizeSize = 4
	maxHeaderBytes = 64 << 10
	maxPlainBytes  = 256 << 20
	maxFileBytes   = 512 << 20
)

var idPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type Config struct {
	Directory        string
	EncryptionKey    string
	SigningKey       string
	OnlineRetention  time.Duration
	ArchiveRetention time.Duration
	BatchSize        int
	MaxSegmentsRun   int
	DryRun           bool
	Now              func() time.Time
}

type Manager struct {
	repo        store.ArchiveStore
	dir         string
	aead        cipher.AEAD
	signer      ed25519.PrivateKey
	online      time.Duration
	retention   time.Duration
	batchSize   int
	maxSegments int
	dryRun      bool
	now         func() time.Time
	runMu       sync.Mutex
	syncDir     func(string) error
	readSegment func(string) ([]byte, error)
}

type fileHeader struct {
	FormatVersion  int       `json:"format_version"`
	SegmentID      string    `json:"segment_id"`
	FirstCollected time.Time `json:"first_collected_at"`
	LastCollected  time.Time `json:"last_collected_at"`
	EventCount     int64     `json:"event_count"`
	PlainSHA256    string    `json:"plain_sha256"`
	Compression    string    `json:"compression"`
	Encryption     string    `json:"encryption"`
	PrevChainHash  string    `json:"prev_chain_hash"`
}

func NewManager(repo store.ArchiveStore, cfg Config) (*Manager, error) {
	if strings.TrimSpace(cfg.Directory) == "" {
		return nil, errors.New("archive directory is required")
	}
	encryptionKey, err := parseKey32(cfg.EncryptionKey)
	if err != nil {
		return nil, fmt.Errorf("archive encryption key: %w", err)
	}
	signingSeed, err := parseKey32(cfg.SigningKey)
	if err != nil {
		return nil, fmt.Errorf("archive signing key: %w", err)
	}
	block, err := aes.NewCipher(encryptionKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if cfg.OnlineRetention <= 0 {
		cfg.OnlineRetention = 30 * 24 * time.Hour
	}
	if cfg.ArchiveRetention <= cfg.OnlineRetention {
		cfg.ArchiveRetention = 180 * 24 * time.Hour
	}
	if cfg.BatchSize <= 0 || cfg.BatchSize > 50000 {
		cfg.BatchSize = 5000
	}
	if cfg.MaxSegmentsRun <= 0 {
		cfg.MaxSegmentsRun = 100
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	m := &Manager{
		repo: repo, dir: cfg.Directory, aead: aead,
		signer: ed25519.NewKeyFromSeed(signingSeed),
		online: cfg.OnlineRetention, retention: cfg.ArchiveRetention,
		batchSize: cfg.BatchSize, maxSegments: cfg.MaxSegmentsRun,
		dryRun: cfg.DryRun, now: cfg.Now,
		syncDir: syncDirectory,
	}
	m.readSegment = m.readSegmentFile
	return m, nil
}

func (m *Manager) Status(ctx context.Context) (store.ArchiveMetrics, error) {
	return m.repo.ArchiveMetrics(ctx)
}

func (m *Manager) Segments(ctx context.Context, limit int) ([]store.ArchiveSegment, error) {
	return m.repo.ListArchiveSegments(ctx, limit)
}

func (m *Manager) Run(ctx context.Context, dryRunOverride *bool) (store.ArchiveRun, error) {
	m.runMu.Lock()
	defer m.runMu.Unlock()
	run := store.ArchiveRun{StartedAt: m.now().UTC(), Status: "running", Details: map[string]any{}}
	dryRun := m.dryRun
	if dryRunOverride != nil {
		dryRun = *dryRunOverride
	}
	run.DryRun = dryRun
	defer func() {
		finished := m.now().UTC()
		run.FinishedAt = &finished
		if id, err := m.repo.SaveArchiveRun(context.WithoutCancel(ctx), run); err == nil {
			run.ID = id
		}
	}()
	if info, err := os.Lstat(m.dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			run.Status, run.Error = "failed", "archive directory is not a real directory"
			return run, errors.New("archive directory must not be a symlink or non-directory")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		run.Status, run.Error = "failed", "inspect archive directory"
		return run, err
	}
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		run.Status, run.Error = "failed", "create archive directory"
		return run, fmt.Errorf("create archive directory: %w", err)
	}
	cutoff := m.now().UTC().Add(-m.online)
	if dryRun {
		count, err := m.repo.CountArchiveCandidates(ctx, cutoff)
		if err != nil {
			run.Status, run.Error = "failed", "count archive candidates"
			return run, err
		}
		estimated := int((count + int64(m.batchSize) - 1) / int64(m.batchSize))
		run.EventsArchived = count
		run.Segments = estimated
		metrics, metricsErr := m.repo.ArchiveMetrics(ctx)
		if metricsErr != nil {
			run.Status, run.Error = "failed", "read archive metrics"
			return run, metricsErr
		}
		run.Details["cutoff"] = cutoff
		run.Details["candidate_events"] = count
		run.Details["estimated_segments"] = estimated
		run.Details["partial"] = false
		run.Details["unverified_segments"] = metrics.UnverifiedSegments
		run.Status = "succeeded"
		return run, nil
	}
	recovered, err := m.recoverUnverified(ctx)
	if err != nil {
		run.Status, run.Error = "failed", "recover unverified archive segment"
		return run, err
	}
	run.Details["recovered_segments"] = recovered
	segments := 0
	for segments < m.maxSegments {
		candidates, err := m.repo.ArchiveCandidates(ctx, cutoff, m.batchSize)
		if err != nil {
			run.Status, run.Error = "failed", "read archive candidates"
			return run, err
		}
		if len(candidates) == 0 {
			break
		}
		segment, err := m.createAndVerify(ctx, candidates)
		if err != nil {
			run.Status, run.Error = "failed", "create or verify archive segment"
			return run, err
		}
		if err := m.repo.CommitArchive(ctx, segment, candidates); err != nil {
			_ = os.Remove(filepath.Join(m.dir, segment.FileName))
			run.Status, run.Error = "failed", "commit archive segment"
			return run, err
		}
		verified := m.now().UTC()
		if err := m.repo.MarkArchiveVerified(ctx, segment.ID, verified); err != nil {
			run.Status, run.Error = "failed", "mark archive verified"
			return run, err
		}
		run.Segments++
		run.EventsArchived += int64(len(candidates))
		segments++
	}
	purged, err := m.purgeExpired(ctx)
	if err != nil {
		run.Status, run.Error = "failed", "purge expired archive"
		return run, err
	}
	run.SegmentsPurged = purged
	run.Status = "succeeded"
	run.Details["cutoff"] = cutoff
	run.Details["archive_directory"] = m.dir
	return run, nil
}

func (m *Manager) recoverUnverified(ctx context.Context) (int, error) {
	recovered := 0
	for recovered < m.maxSegments {
		segments, err := m.repo.ListUnverifiedArchiveSegments(ctx, 100)
		if err != nil {
			return recovered, err
		}
		if len(segments) == 0 {
			return recovered, nil
		}
		for _, segment := range segments {
			raw, err := m.readSegment(segment.FileName)
			if err != nil {
				return recovered, fmt.Errorf("read unverified segment %s: %w", segment.ID, err)
			}
			if err := m.verifyBytes(raw, segment, int(segment.EventCount)); err != nil {
				return recovered, fmt.Errorf("verify unverified segment %s: %w", segment.ID, err)
			}
			if err := m.repo.MarkArchiveVerified(ctx, segment.ID, m.now().UTC()); err != nil {
				return recovered, err
			}
			recovered++
			if recovered >= m.maxSegments {
				return recovered, nil
			}
		}
	}
	return recovered, nil
}

func (m *Manager) createAndVerify(ctx context.Context, events []store.ArchivedEvent) (store.ArchiveSegment, error) {
	if len(events) == 0 {
		return store.ArchiveSegment{}, errors.New("cannot archive an empty event set")
	}
	id, err := newUUID()
	if err != nil {
		return store.ArchiveSegment{}, err
	}
	payload, err := encodeEvents(events)
	if err != nil {
		return store.ArchiveSegment{}, err
	}
	defer zero(payload)
	plainHash := sha256Hex(payload)
	encoder, err := zstd.NewWriter(nil)
	if err != nil {
		return store.ArchiveSegment{}, err
	}
	compressed := encoder.EncodeAll(payload, nil)
	_ = encoder.Close()
	defer zero(compressed)
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return store.ArchiveSegment{}, err
	}
	ciphertext := m.aead.Seal(nil, nonce, compressed, []byte(id))
	prevChain, err := m.repo.LastArchiveChainHash(ctx)
	if err != nil {
		return store.ArchiveSegment{}, err
	}
	header := fileHeader{
		FormatVersion: formatVersion, SegmentID: id,
		FirstCollected: events[0].CollectedAt.UTC(),
		LastCollected:  events[len(events)-1].CollectedAt.UTC(),
		EventCount:     int64(len(events)), PlainSHA256: plainHash,
		Compression: "zstd", Encryption: "aes-256-gcm",
		PrevChainHash: prevChain,
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return store.ArchiveSegment{}, err
	}
	if len(headerJSON) > maxHeaderBytes {
		return store.ArchiveSegment{}, errors.New("archive header exceeds limit")
	}
	unsigned := encodeEnvelope(headerJSON, nonce, ciphertext)
	signature := ed25519.Sign(m.signer, unsigned)
	fileBytes := append(unsigned, signature...)
	cipherHash := sha256Hex(fileBytes)
	chainHash := archiveChainHash(prevChain, cipherHash)
	fileName := id + ".argus"
	finalPath := filepath.Join(m.dir, fileName)
	temp, err := os.CreateTemp(m.dir, ".segment-*.tmp")
	if err != nil {
		return store.ArchiveSegment{}, err
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return store.ArchiveSegment{}, err
	}
	if _, err := temp.Write(fileBytes); err != nil {
		_ = temp.Close()
		return store.ArchiveSegment{}, err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return store.ArchiveSegment{}, err
	}
	if err := temp.Close(); err != nil {
		return store.ArchiveSegment{}, err
	}
	segment := store.ArchiveSegment{
		ID: id, FileName: fileName, FirstCollectedAt: header.FirstCollected,
		LastCollectedAt: header.LastCollected, EventCount: header.EventCount,
		PlainSHA256: plainHash, CipherSHA256: cipherHash,
		PrevChainHash: prevChain, ChainHash: chainHash,
		Signature:     base64.StdEncoding.EncodeToString(signature),
		FormatVersion: formatVersion, CreatedAt: m.now().UTC(),
	}
	if err := m.verifyBytes(fileBytes, segment, int(segment.EventCount)); err != nil {
		return store.ArchiveSegment{}, err
	}
	if err := os.Rename(tempName, finalPath); err != nil {
		return store.ArchiveSegment{}, err
	}
	if err := m.syncDir(m.dir); err != nil {
		_ = os.Remove(finalPath)
		return store.ArchiveSegment{}, fmt.Errorf("sync archive directory: %w", err)
	}
	onDisk, err := m.readSegment(fileName)
	if err != nil {
		_ = os.Remove(finalPath)
		return store.ArchiveSegment{}, fmt.Errorf("read back archive segment: %w", err)
	}
	if err := m.verifyBytes(onDisk, segment, int(segment.EventCount)); err != nil {
		_ = os.Remove(finalPath)
		return store.ArchiveSegment{}, fmt.Errorf("verify archive segment on disk: %w", err)
	}
	return segment, nil
}

func (m *Manager) VerifySegment(ctx context.Context, id string) (store.ArchiveSegment, error) {
	segment, err := m.repo.GetArchiveSegment(ctx, id)
	if err != nil {
		return store.ArchiveSegment{}, err
	}
	if segment.PurgedAt != nil {
		return store.ArchiveSegment{}, errors.New("archive segment has been purged")
	}
	raw, err := m.readSegmentFile(segment.FileName)
	if err != nil {
		return store.ArchiveSegment{}, err
	}
	if err := m.verifyBytes(raw, segment, int(segment.EventCount)); err != nil {
		return store.ArchiveSegment{}, err
	}
	now := m.now().UTC()
	if err := m.repo.MarkArchiveVerified(ctx, id, now); err != nil {
		return store.ArchiveSegment{}, err
	}
	segment.VerifiedAt = &now
	return segment, nil
}

func (m *Manager) verifyBytes(raw []byte, expected store.ArchiveSegment, expectedCount int) error {
	if int64(len(raw)) > maxFileBytes {
		return errors.New("archive segment exceeds maximum size")
	}
	if len(raw) < len(magic)+headerSizeSize+nonceSize+16+ed25519.SignatureSize {
		return errors.New("archive segment is truncated")
	}
	if string(raw[:len(magic)]) != magic {
		return errors.New("archive magic does not match")
	}
	unsigned := raw[:len(raw)-ed25519.SignatureSize]
	signature := raw[len(raw)-ed25519.SignatureSize:]
	if !ed25519.Verify(m.signer.Public().(ed25519.PublicKey), unsigned, signature) {
		return errors.New("archive signature is invalid")
	}
	pos := len(magic)
	headerLen := int(binary.BigEndian.Uint32(raw[pos : pos+headerSizeSize]))
	pos += headerSizeSize
	if headerLen <= 0 || headerLen > maxHeaderBytes || pos+headerLen+nonceSize >= len(unsigned) {
		return errors.New("archive header length is invalid")
	}
	var header fileHeader
	if err := json.Unmarshal(raw[pos:pos+headerLen], &header); err != nil {
		return fmt.Errorf("decode archive header: %w", err)
	}
	pos += headerLen
	if header.SegmentID != expected.ID || header.FormatVersion != formatVersion || header.EventCount != expected.EventCount {
		return errors.New("archive metadata mismatch")
	}
	if !header.FirstCollected.Equal(expected.FirstCollectedAt) || !header.LastCollected.Equal(expected.LastCollectedAt) {
		return errors.New("archive collection range mismatch")
	}
	if header.PlainSHA256 != expected.PlainSHA256 || header.PrevChainHash != expected.PrevChainHash {
		return errors.New("archive hash or chain metadata mismatch")
	}
	if base64.StdEncoding.EncodeToString(signature) != expected.Signature {
		return errors.New("archive signature metadata mismatch")
	}
	if sha256Hex(raw) != expected.CipherSHA256 {
		return errors.New("archive ciphertext digest mismatch")
	}
	if archiveChainHash(expected.PrevChainHash, expected.CipherSHA256) != expected.ChainHash {
		return errors.New("archive chain hash mismatch")
	}
	nonce := raw[pos : pos+nonceSize]
	pos += nonceSize
	ciphertext := raw[pos:len(unsigned)]
	compressed, err := m.aead.Open(nil, nonce, ciphertext, []byte(header.SegmentID))
	if err != nil {
		return errors.New("archive authentication failed")
	}
	defer zero(compressed)
	decoder, err := zstd.NewReader(nil)
	if err != nil {
		return err
	}
	defer decoder.Close()
	plain, err := decoder.DecodeAll(compressed, nil)
	if err != nil {
		return fmt.Errorf("decompress archive: %w", err)
	}
	defer zero(plain)
	if sha256Hex(plain) != header.PlainSHA256 {
		return errors.New("archive plaintext digest mismatch")
	}
	count, err := countJSONLines(plain)
	if err != nil {
		return err
	}
	if count != expectedCount || int64(count) != header.EventCount {
		return fmt.Errorf("archive event count mismatch: got %d", count)
	}
	return nil
}

func encodeEvents(events []store.ArchivedEvent) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	for _, event := range events {
		if err := encoder.Encode(event); err != nil {
			return nil, err
		}
		if buffer.Len() > maxPlainBytes {
			return nil, errors.New("archive plaintext exceeds the configured safety limit")
		}
	}
	return buffer.Bytes(), nil
}

func countJSONLines(raw []byte) (int, error) {
	count := 0
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64<<10), 16<<20)
	for scanner.Scan() {
		var item struct {
			EventID string `json:"event_id"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &item); err != nil || !idPattern.MatchString(item.EventID) {
			return 0, errors.New("archive contains an invalid event record")
		}
		count++
	}
	return count, scanner.Err()
}

func encodeEnvelope(header, nonce, ciphertext []byte) []byte {
	out := make([]byte, 0, len(magic)+headerSizeSize+len(header)+len(nonce)+len(ciphertext))
	out = append(out, magic...)
	var length [headerSizeSize]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(header)))
	out = append(out, length[:]...)
	out = append(out, header...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)
	return out
}

func (m *Manager) readSegmentFile(name string) ([]byte, error) {
	if filepath.Base(name) != name || !strings.HasSuffix(name, ".argus") {
		return nil, errors.New("invalid archive filename")
	}
	path := filepath.Join(m.dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxFileBytes {
		return nil, errors.New("archive file is not a bounded regular file")
	}
	return os.ReadFile(path)
}

func syncDirectory(dir string) error {
	file, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := file.Sync()
	closeErr := file.Close()
	if syncErr != nil {
		// macOS does not support fsync(2) on directory descriptors. The
		// production deployment target is Linux, where errors are preserved.
		if runtime.GOOS != "linux" && (errors.Is(syncErr, syscall.EINVAL) || errors.Is(syncErr, syscall.ENOTSUP)) {
			syncErr = nil
		}
	}
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func (m *Manager) purgeExpired(ctx context.Context) (int, error) {
	before := m.now().UTC().Add(-m.retention)
	segments, err := m.repo.ArchiveSegmentsToPurge(ctx, before, 1000)
	if err != nil {
		return 0, err
	}
	var ids []string
	for _, segment := range segments {
		if segment.VerifiedAt == nil {
			return len(ids), fmt.Errorf("refusing to purge unverified segment %s", segment.ID)
		}
		path := filepath.Join(m.dir, filepath.Base(segment.FileName))
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return len(ids), err
		}
		ids = append(ids, segment.ID)
	}
	if len(ids) > 0 {
		if err := m.repo.MarkArchiveSegmentsPurged(ctx, ids, m.now().UTC()); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

func archiveChainHash(previous, cipherHash string) string {
	sum := sha256.Sum256([]byte(previous + "\n" + cipherHash))
	return hex.EncodeToString(sum[:])
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func parseKey32(encoded string) ([]byte, error) {
	encoded = strings.TrimSpace(encoded)
	if raw, err := hex.DecodeString(encoded); err == nil && len(raw) == 32 {
		return raw, nil
	}
	for _, decode := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err := decode.DecodeString(encoded); err == nil && len(raw) == 32 {
			return raw, nil
		}
	}
	return nil, errors.New("must encode exactly 32 bytes as hex or base64")
}

func newUUID() (string, error) {
	var raw [16]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", err
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16]), nil
}

// zero overwrites disposable plaintext buffers. This is best effort: Go may
// retain copies in memory, but the code never logs, encodes, or persists them.
func zero(raw []byte) {
	for i := range raw {
		raw[i] = 0
	}
}
