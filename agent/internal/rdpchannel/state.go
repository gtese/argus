package rdpchannel

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	stateVersion    = 1
	maxStateBytes   = 1 << 20
	maxTrackedFiles = 1024
	stateRetention  = 7 * 24 * time.Hour
)

type fileCursor struct {
	Path       string    `json:"path"`
	FileID     string    `json:"file_id"`
	Offset     int64     `json:"offset"`
	PID        int       `json:"pid"`
	UID        uint32    `json:"uid"`
	LastSeenAt time.Time `json:"last_seen_at"`
}

type persistedState struct {
	Version     int                   `json:"version"`
	Initialized bool                  `json:"initialized"`
	Files       map[string]fileCursor `json:"files"`
}

func emptyState() persistedState {
	return persistedState{Version: stateVersion, Files: make(map[string]fileCursor)}
}

func loadState(path string) (persistedState, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return emptyState(), nil
	}
	if err != nil {
		return persistedState{}, fmt.Errorf("read RDP channel state: %w", err)
	}
	if len(raw) > maxStateBytes {
		return persistedState{}, errors.New("RDP channel state exceeds limit")
	}
	state := emptyState()
	if err := json.Unmarshal(raw, &state); err != nil {
		return persistedState{}, fmt.Errorf("decode RDP channel state: %w", err)
	}
	if state.Version != stateVersion {
		return persistedState{}, fmt.Errorf("unsupported RDP channel state version %d", state.Version)
	}
	if state.Files == nil {
		state.Files = make(map[string]fileCursor)
	}
	for key, cursor := range state.Files {
		if key == "" || cursor.FileID == "" || cursor.Path == "" || cursor.Offset < 0 || cursor.PID <= 0 {
			return persistedState{}, fmt.Errorf("invalid RDP channel cursor %q", key)
		}
	}
	return state, nil
}

func saveState(path string, state persistedState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if len(raw) > maxStateBytes {
		return errors.New("RDP channel state exceeds limit")
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".rdp-channel-state-*")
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
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func pruneState(state *persistedState, now time.Time) {
	var oldestKey string
	var oldest time.Time
	for key, cursor := range state.Files {
		if now.Sub(cursor.LastSeenAt) > stateRetention {
			delete(state.Files, key)
			continue
		}
		if len(state.Files) <= maxTrackedFiles {
			continue
		}
		if oldestKey == "" || cursor.LastSeenAt.Before(oldest) {
			oldestKey, oldest = key, cursor.LastSeenAt
		}
	}
	if len(state.Files) > maxTrackedFiles && oldestKey != "" {
		delete(state.Files, oldestKey)
	}
}
