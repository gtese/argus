package gatewayrelay

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

const (
	relayStateVersion  = 1
	maxRelayStateBytes = 4 << 20
	maxRecordedGaps    = 100
)

type FileCursor struct {
	Path   string `json:"path"`
	FileID string `json:"file_id"`
	Offset int64  `json:"offset"`
}

type PendingBatch struct {
	Batch     v1.GatewayBatch       `json:"batch"`
	NextFiles map[string]FileCursor `json:"next_files"`
}

type CoverageGap struct {
	DetectedAt time.Time `json:"detected_at"`
	Source     string    `json:"source"`
	Reason     string    `json:"reason"`
}

type State struct {
	Version       int                   `json:"version"`
	Role          string                `json:"role"`
	LastChainHash string                `json:"last_chain_hash"`
	Files         map[string]FileCursor `json:"files"`
	Pending       *PendingBatch         `json:"pending,omitempty"`
	Gaps          []CoverageGap         `json:"gaps,omitempty"`
}

type Store struct {
	Dir string
}

func NewStore(dir string) *Store {
	return &Store{Dir: dir}
}

func emptyState() State {
	return State{Version: relayStateVersion, Files: make(map[string]FileCursor)}
}

func cloneFiles(files map[string]FileCursor) map[string]FileCursor {
	out := make(map[string]FileCursor, len(files))
	for key, value := range files {
		out[key] = value
	}
	return out
}

func (s *Store) Load() (State, error) {
	path := filepath.Join(s.Dir, "relay-state.json")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return emptyState(), nil
	}
	if err != nil {
		return State{}, fmt.Errorf("read relay state: %w", err)
	}
	if len(raw) > maxRelayStateBytes {
		return State{}, errors.New("relay state exceeds the size limit")
	}
	var state State
	if err := json.Unmarshal(raw, &state); err != nil {
		return State{}, fmt.Errorf("decode relay state: %w", err)
	}
	if state.Version != relayStateVersion {
		return State{}, fmt.Errorf("unsupported relay state version %d", state.Version)
	}
	if state.Role != "" && state.Role != "agent" && state.Role != "gateway" {
		return State{}, errors.New("invalid relay role in state")
	}
	if state.Files == nil {
		state.Files = make(map[string]FileCursor)
	}
	for source, cursor := range state.Files {
		if cursor.Offset < 0 || cursor.Path == "" || cursor.FileID == "" {
			return State{}, fmt.Errorf("invalid cursor for source %q", source)
		}
	}
	if state.Pending != nil {
		if err := state.Pending.Batch.Validate(); err != nil {
			return State{}, fmt.Errorf("invalid pending gateway batch: %w", err)
		}
		hash, err := v1.GatewayChainHash(state.Pending.Batch.PrevChainHash, state.Pending.Batch.Summaries)
		if err != nil || hash != state.Pending.Batch.BatchHash {
			return State{}, errors.New("pending gateway batch hash mismatch")
		}
		if state.Pending.Batch.PrevChainHash != state.LastChainHash {
			return State{}, errors.New("pending gateway batch does not follow committed chain")
		}
		if state.Pending.NextFiles == nil {
			return State{}, errors.New("pending gateway batch has no next file positions")
		}
		for source, cursor := range state.Pending.NextFiles {
			if cursor.Offset < 0 || cursor.Path == "" || cursor.FileID == "" {
				return State{}, fmt.Errorf("invalid pending cursor for source %q", source)
			}
		}
	}
	if len(state.Gaps) > maxRecordedGaps {
		state.Gaps = append([]CoverageGap(nil), state.Gaps[len(state.Gaps)-maxRecordedGaps:]...)
	}
	return state, nil
}

func atomicStateWrite(path string, raw []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".relay-state-*")
	if err != nil {
		return err
	}
	tempPath := file.Name()
	cleanup := true
	defer func() {
		_ = file.Close()
		if cleanup {
			_ = os.Remove(tempPath)
		}
	}()
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	if _, err := file.Write(raw); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	cleanup = false
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (s *Store) Save(state State) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("create relay state directory: %w", err)
	}
	if err := os.Chmod(s.Dir, 0o700); err != nil {
		return fmt.Errorf("protect relay state directory: %w", err)
	}
	if state.Version == 0 {
		state.Version = relayStateVersion
	}
	if state.Files == nil {
		state.Files = make(map[string]FileCursor)
	}
	if len(state.Gaps) > maxRecordedGaps {
		state.Gaps = append([]CoverageGap(nil), state.Gaps[len(state.Gaps)-maxRecordedGaps:]...)
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("encode relay state: %w", err)
	}
	if len(raw) > maxRelayStateBytes {
		return errors.New("relay state exceeds the size limit")
	}
	return atomicStateWrite(filepath.Join(s.Dir, "relay-state.json"), raw)
}

func appendGap(state *State, now time.Time, source, reason string) {
	if len(state.Gaps) > 0 {
		last := state.Gaps[len(state.Gaps)-1]
		if last.Source == source && last.Reason == reason {
			return
		}
	}
	state.Gaps = append(state.Gaps, CoverageGap{DetectedAt: now.UTC(), Source: source, Reason: reason})
	if len(state.Gaps) > maxRecordedGaps {
		state.Gaps = append([]CoverageGap(nil), state.Gaps[len(state.Gaps)-maxRecordedGaps:]...)
	}
}
