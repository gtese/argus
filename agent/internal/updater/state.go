package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	StatusIdle       = "idle"
	StatusActivating = "activating"
	StatusRolledBack = "rolled_back"
	StatusFailed     = "failed"
)

type State struct {
	CurrentVersion      string    `json:"current_version"`
	PreviousVersion     string    `json:"previous_version,omitempty"`
	AttemptedVersion    string    `json:"attempted_version,omitempty"`
	Status              string    `json:"status"`
	LastError           string    `json:"last_error,omitempty"`
	RollbackCount       uint64    `json:"rollback_count"`
	BackupDirectory     string    `json:"backup_directory,omitempty"`
	ActivationDeadline  time.Time `json:"activation_deadline,omitempty"`
	Attempts            uint32    `json:"attempts,omitempty"`
	Retryable           bool      `json:"retryable,omitempty"`
	NextAttemptAt       time.Time `json:"next_attempt_at,omitempty"`
	HighestPublishedAt  time.Time `json:"highest_published_at,omitempty"`
	HighestReleaseSeq   uint64    `json:"highest_release_sequence,omitempty"`
	AttemptedPublished  time.Time `json:"attempted_published_at,omitempty"`
	AttemptedReleaseSeq uint64    `json:"attempted_release_sequence,omitempty"`
	UpdatedAt           time.Time `json:"updated_at"`
}

func loadState(dir string, now time.Time) (State, error) {
	path := filepath.Join(dir, "release-state.json")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return State{Status: StatusIdle, UpdatedAt: now.UTC()}, nil
	}
	if err != nil {
		return State{}, fmt.Errorf("stat release state: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > 64<<10 {
		return State{}, errors.New("release state must be a small regular file with no group/other permissions")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return State{}, fmt.Errorf("read release state: %w", err)
	}
	var state State
	if err := json.Unmarshal(raw, &state); err != nil {
		return State{}, fmt.Errorf("decode release state: %w", err)
	}
	if state.Status == "" {
		state.Status = StatusIdle
	}
	return state, nil
}

func saveState(dir string, state State, now time.Time) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create updater state directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("protect updater state directory: %w", err)
	}
	state.UpdatedAt = now.UTC()
	raw, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("encode release state: %w", err)
	}
	return atomicWrite(filepath.Join(dir, "release-state.json"), append(raw, '\n'), 0o600)
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".argus-update-*")
	if err != nil {
		return fmt.Errorf("create temporary file in %s: %w", dir, err)
	}
	name := tmp.Name()
	remove := true
	defer func() {
		if remove {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	remove = false
	return nil
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open directory %s: %w", path, err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync directory %s: %w", path, err)
	}
	return nil
}
