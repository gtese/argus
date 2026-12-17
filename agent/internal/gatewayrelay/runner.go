package gatewayrelay

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

const (
	maxSources            = 2
	maxSelectedSummaries  = 128
	maxReadBytesPerFile   = 1 << 20
	maxOversizedLineDrain = 1 << 20
)

type Source struct {
	Name   string
	Path   string
	Policy string
}

type Sender interface {
	Send(context.Context, v1.GatewayBatch) error
}

type Runner struct {
	GatewayID        string
	PrivateKey       *ecdsa.PrivateKey
	Sources          []Source
	State            *Store
	Sender           Sender
	StartAtBeginning bool
	Now              func() time.Time
}

type selectedSummary struct {
	Summary    v1.GatewaySummary
	NextOffset int64
}

type sourceReadResult struct {
	Items          []selectedSummary
	AdvanceOffset  int64
	InvalidLines   int
	OversizedLines int
}

func fileIdentity(info os.FileInfo) (string, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("log file has unsupported stat metadata")
	}
	return fmt.Sprintf("%d:%d", stat.Dev, stat.Ino), nil
}

func validateRunner(runner Runner) error {
	if runner.GatewayID == "" || runner.PrivateKey == nil || runner.State == nil || runner.Sender == nil {
		return errors.New("gateway ID, private key, state store, and sender are required")
	}
	if len(runner.Sources) == 0 || len(runner.Sources) > maxSources {
		return fmt.Errorf("between 1 and %d log sources are supported", maxSources)
	}
	seen := make(map[string]struct{}, len(runner.Sources))
	for _, source := range runner.Sources {
		if source.Name == "" || source.Name == "-" || strings.ContainsAny(source.Name, "\x00\r\n/\\") || len(source.Name) > 64 {
			return errors.New("log source name is invalid")
		}
		if _, exists := seen[source.Name]; exists {
			return errors.New("log source names must be unique")
		}
		seen[source.Name] = struct{}{}
		if !strings.HasPrefix(source.Path, "/") {
			return errors.New("log source path must be absolute")
		}
		if _, err := v1.NormalizeGatewaySummary(v1.GatewaySummary{
			ID:          "0190f5be-6c00-7000-8000-000000000001",
			CollectedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			SourceIP:    "127.0.0.1", DestinationDomain: "example.com", DestinationPort: 443,
			Protocol: "https", Action: v1.GatewayActionAllowed, PolicyLabel: source.Policy,
		}); err != nil {
			return errors.New("log source policy label is invalid")
		}
	}
	return nil
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *Runner) RunOnce(ctx context.Context) (int, error) {
	if err := validateRunner(*r); err != nil {
		return 0, err
	}
	state, err := r.State.Load()
	if err != nil {
		return 0, err
	}
	if state.Pending != nil {
		if err := r.Sender.Send(ctx, state.Pending.Batch); err != nil {
			return 0, err
		}
		return r.promote(state.Pending.Batch.BatchHash, len(state.Pending.Batch.Summaries))
	}

	stateChanged := false
	for _, source := range r.Sources {
		info, err := os.Stat(source.Path)
		if err != nil {
			appendGap(&state, r.now(), source.Name, "log_unavailable")
			stateChanged = true
			continue
		}
		if !info.Mode().IsRegular() {
			appendGap(&state, r.now(), source.Name, "log_not_regular")
			stateChanged = true
			continue
		}
		identity, err := fileIdentity(info)
		if err != nil {
			return 0, err
		}
		cursor, exists := state.Files[source.Name]
		if !exists {
			offset := info.Size()
			if r.StartAtBeginning {
				offset = 0
			}
			state.Files[source.Name] = FileCursor{Path: source.Path, FileID: identity, Offset: offset}
			stateChanged = true
			continue
		}
		if cursor.FileID != identity {
			appendGap(&state, r.now(), source.Name, "rotated_before_read")
			state.Files[source.Name] = FileCursor{Path: source.Path, FileID: identity, Offset: 0}
			stateChanged = true
		} else if info.Size() < cursor.Offset {
			appendGap(&state, r.now(), source.Name, "truncated")
			state.Files[source.Name] = FileCursor{Path: source.Path, FileID: identity, Offset: 0}
			stateChanged = true
		}
	}
	if stateChanged {
		if err := r.State.Save(state); err != nil {
			return 0, err
		}
	}

	results := make(map[string]sourceReadResult, len(r.Sources))
	for _, source := range r.Sources {
		cursor, ok := state.Files[source.Name]
		if !ok {
			continue
		}
		result, err := r.readSource(source, cursor)
		if err != nil {
			appendGap(&state, r.now(), source.Name, "log_read_failed")
			if saveErr := r.State.Save(state); saveErr != nil {
				return 0, saveErr
			}
			return 0, err
		}
		results[source.Name] = result
		if result.InvalidLines > 0 {
			appendGap(&state, r.now(), source.Name, "invalid_log_line")
		}
		if result.OversizedLines > 0 {
			appendGap(&state, r.now(), source.Name, "oversized_log_line")
		}
	}

	selectedBySource := make(map[string][]selectedSummary, len(r.Sources))
	var selected []selectedSummary
	for position := 0; len(selected) < maxSelectedSummaries; position++ {
		added := false
		for _, source := range r.Sources {
			items := results[source.Name].Items
			if position >= len(items) {
				continue
			}
			item := items[position]
			selectedBySource[source.Name] = append(selectedBySource[source.Name], item)
			selected = append(selected, item)
			added = true
			if len(selected) == maxSelectedSummaries {
				break
			}
		}
		if !added {
			break
		}
	}
	nextFiles := cloneFiles(state.Files)
	for _, source := range r.Sources {
		cursor, exists := nextFiles[source.Name]
		if !exists {
			continue
		}
		chosen := selectedBySource[source.Name]
		if len(chosen) > 0 {
			cursor.Offset = chosen[len(chosen)-1].NextOffset
		} else if len(results[source.Name].Items) == 0 {
			cursor.Offset = results[source.Name].AdvanceOffset
		}
		nextFiles[source.Name] = cursor
	}
	if len(selected) == 0 {
		state.Files = nextFiles
		if err := r.State.Save(state); err != nil {
			return 0, err
		}
		return 0, nil
	}

	summaries := make([]v1.GatewaySummary, 0, len(selected))
	for _, item := range selected {
		summaries = append(summaries, item.Summary)
	}
	sort.SliceStable(summaries, func(i, j int) bool {
		if summaries[i].CollectedAt.Equal(summaries[j].CollectedAt) {
			return summaries[i].ID < summaries[j].ID
		}
		return summaries[i].CollectedAt.Before(summaries[j].CollectedAt)
	})
	batch, err := r.signBatch(state.LastChainHash, summaries)
	if err != nil {
		return 0, err
	}
	state.Pending = &PendingBatch{Batch: batch, NextFiles: nextFiles}
	if err := r.State.Save(state); err != nil {
		return 0, err
	}
	if err := r.Sender.Send(ctx, batch); err != nil {
		return 0, err
	}
	return r.promote(batch.BatchHash, len(summaries))
}

func (r *Runner) promote(batchHash string, count int) (int, error) {
	state, err := r.State.Load()
	if err != nil {
		return 0, err
	}
	if state.Pending == nil || state.Pending.Batch.BatchHash != batchHash {
		return 0, errors.New("pending gateway batch changed before acknowledgement")
	}
	state.LastChainHash = batchHash
	state.Files = cloneFiles(state.Pending.NextFiles)
	state.Pending = nil
	if err := r.State.Save(state); err != nil {
		return 0, err
	}
	return count, nil
}

func (r *Runner) signBatch(previous string, summaries []v1.GatewaySummary) (v1.GatewayBatch, error) {
	hash, err := v1.GatewayChainHash(previous, summaries)
	if err != nil {
		return v1.GatewayBatch{}, err
	}
	digest, err := v1.BatchHashBytes(hash)
	if err != nil {
		return v1.GatewayBatch{}, err
	}
	signature, err := ecdsa.SignASN1(rand.Reader, r.PrivateKey, digest)
	if err != nil {
		return v1.GatewayBatch{}, fmt.Errorf("sign gateway batch: %w", err)
	}
	hashInput := sha256.New()
	_, _ = io.WriteString(hashInput, "argus-gateway-batch\x00"+r.GatewayID+"\x00"+previous)
	for _, summary := range summaries {
		_, _ = io.WriteString(hashInput, "\x00"+summary.ID)
	}
	sum := hashInput.Sum(nil)
	sum[6] = (sum[6] & 0x0f) | 0x50
	sum[8] = (sum[8] & 0x3f) | 0x80
	value := hex.EncodeToString(sum[:16])
	batchID := value[0:8] + "-" + value[8:12] + "-" + value[12:16] + "-" + value[16:20] + "-" + value[20:32]
	batch := v1.GatewayBatch{
		SchemaVersion: v1.GatewaySchemaVersion, BatchID: batchID, GatewayID: r.GatewayID,
		PrevChainHash: previous, BatchHash: hash,
		Signature: base64.StdEncoding.EncodeToString(signature), Summaries: summaries,
	}
	return batch, batch.Validate()
}

func (r *Runner) readSource(source Source, cursor FileCursor) (sourceReadResult, error) {
	result := sourceReadResult{AdvanceOffset: cursor.Offset}
	file, err := os.Open(source.Path)
	if err != nil {
		return result, err
	}
	defer file.Close()
	if _, err := file.Seek(cursor.Offset, io.SeekStart); err != nil {
		return result, err
	}
	limited := &io.LimitedReader{R: file, N: maxReadBytesPerFile}
	reader := bufio.NewReaderSize(limited, maxSquidLineBytes+2)
	consumed := int64(0)
	for {
		lineStart := cursor.Offset + consumed
		line, readErr := reader.ReadSlice('\n')
		if errors.Is(readErr, bufio.ErrBufferFull) {
			consumed += int64(len(line))
			drained := int64(0)
			for errors.Is(readErr, bufio.ErrBufferFull) {
				if drained > maxOversizedLineDrain {
					return result, errors.New("oversized log line exceeds the drain limit")
				}
				line, readErr = reader.ReadSlice('\n')
				consumed += int64(len(line))
				drained += int64(len(line))
			}
			if errors.Is(readErr, io.EOF) {
				result.AdvanceOffset = lineStart
				return result, nil
			}
			if readErr != nil {
				return result, readErr
			}
			result.OversizedLines++
			result.AdvanceOffset = cursor.Offset + consumed
			continue
		}
		if errors.Is(readErr, io.EOF) {
			// An unterminated tail may still be written by Squid. Leave it
			// uncommitted and reread it after the newline arrives.
			return result, nil
		}
		if readErr != nil {
			return result, readErr
		}
		consumed += int64(len(line))
		result.AdvanceOffset = cursor.Offset + consumed
		text := strings.TrimRight(string(line), "\r\n")
		if text == "" {
			continue
		}
		summary, parseErr := ParseSquidLine(ParseInput{
			Line: text, SourceName: source.Name, Policy: source.Policy,
			GatewayID: r.GatewayID, FileID: cursor.FileID, Offset: lineStart,
		})
		if parseErr != nil {
			result.InvalidLines++
			continue
		}
		result.Items = append(result.Items, selectedSummary{Summary: summary, NextOffset: cursor.Offset + consumed})
	}
}
