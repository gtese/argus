package store

import (
	"errors"
	"strings"
)

// ValidateWhitelistUsername accepts one exact login name. Wildcards and
// domain/path separators are rejected so a rule cannot accidentally match
// unrelated accounts.
func ValidateWhitelistUsername(value string) (string, error) {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 128 {
		return "", errors.New("username must be a bounded exact account name")
	}
	for index, r := range value {
		if index == 0 {
			if !isASCIIAlphaNumeric(r) {
				return "", errors.New("username must start with an ASCII letter or digit")
			}
			continue
		}
		if !isASCIIAlphaNumeric(r) && r != '.' && r != '_' && r != '-' && r != '@' && r != '$' {
			return "", errors.New("username contains unsupported characters")
		}
	}
	return value, nil
}

func isASCIIAlphaNumeric(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
}

func validateUserWhitelistEntry(entry UserWhitelistEntry) (UserWhitelistEntry, error) {
	username, err := ValidateWhitelistUsername(entry.Username)
	if err != nil {
		return UserWhitelistEntry{}, err
	}
	entry.Username = username
	entry.Label = strings.TrimSpace(entry.Label)
	entry.Reason = strings.TrimSpace(entry.Reason)
	if entry.Reason == "" || len(entry.Reason) > 500 {
		return UserWhitelistEntry{}, errors.New("reason is required and must not exceed 500 bytes")
	}
	if len(entry.Label) > 200 {
		return UserWhitelistEntry{}, errors.New("label must not exceed 200 bytes")
	}
	return entry, nil
}

func normalizeUserWhitelistDeleteReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 500 {
		return "", errors.New("reason is required and must not exceed 500 bytes")
	}
	return reason, nil
}

func userWhitelistKey(username string) string {
	return strings.ToLower(strings.TrimSpace(username))
}

func UserWhitelistSet(entries []UserWhitelistEntry) map[string]struct{} {
	set := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if entry.Enabled {
			set[userWhitelistKey(entry.Username)] = struct{}{}
		}
	}
	return set
}

func UserAlertSuppressed(username string, whitelist map[string]struct{}) bool {
	key := userWhitelistKey(username)
	if key == "" {
		return false
	}
	_, ok := whitelist[key]
	return ok
}
