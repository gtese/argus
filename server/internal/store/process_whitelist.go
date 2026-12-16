package store

import (
	"errors"
	"path"
	"strings"
)

const DefaultProcessWhitelistID = "00000000-0000-4000-8000-000000000001"

// ValidateExecutablePath enforces an exact, canonical absolute path. Process
// whitelist entries intentionally do not support basenames or patterns.
func ValidateExecutablePath(value string) (string, error) {
	if value == "" || len(value) > 4096 || value != strings.TrimSpace(value) {
		return "", errors.New("executable must be a bounded absolute path")
	}
	if strings.ContainsAny(value, "*?[]") {
		return "", errors.New("executable must not contain wildcards or control characters")
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] == 0x7f {
			return "", errors.New("executable must not contain wildcards or control characters")
		}
	}
	if !strings.HasPrefix(value, "/") || len(value) < 2 || path.Clean(value) != value {
		return "", errors.New("executable must be a canonical absolute path")
	}
	for _, part := range strings.Split(value, "/") {
		if part == "." || part == ".." {
			return "", errors.New("executable must not contain dot path segments")
		}
	}
	return value, nil
}

func validateProcessWhitelistEntry(entry ProcessWhitelistEntry) (ProcessWhitelistEntry, error) {
	executable, err := ValidateExecutablePath(entry.Executable)
	if err != nil {
		return ProcessWhitelistEntry{}, err
	}
	entry.Executable = executable
	entry.Label = strings.TrimSpace(entry.Label)
	entry.Reason = strings.TrimSpace(entry.Reason)
	if entry.Reason == "" || len(entry.Reason) > 500 {
		return ProcessWhitelistEntry{}, errors.New("reason is required and must not exceed 500 bytes")
	}
	if len(entry.Label) > 200 {
		return ProcessWhitelistEntry{}, errors.New("label must not exceed 200 bytes")
	}
	return entry, nil
}

func normalizeProcessWhitelistDeleteReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 500 {
		return "", errors.New("reason is required and must not exceed 500 bytes")
	}
	return reason, nil
}

func ProcessWhitelistSet(entries []ProcessWhitelistEntry) map[string]struct{} {
	set := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if entry.Enabled {
			set[entry.Executable] = struct{}{}
		}
	}
	return set
}

func processAlertSuppressed(eventExecutable string, whitelist map[string]struct{}) bool {
	if strings.TrimSpace(eventExecutable) == "" {
		return false
	}
	_, ok := whitelist[eventExecutable]
	return ok
}
