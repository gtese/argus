package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gtese/argus/server/internal/store"
)

func (s *server) listUserWhitelist(w http.ResponseWriter, r *http.Request, _ string) {
	entries, err := s.Store.ListUserWhitelist(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list user whitelist")
		return
	}
	if entries == nil {
		entries = []store.UserWhitelistEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func (s *server) createUserWhitelistEntry(w http.ResponseWriter, r *http.Request, username string) {
	var request struct {
		Username string `json:"username"`
		Label    string `json:"label"`
		Reason   string `json:"reason"`
		Enabled  *bool  `json:"enabled"`
	}
	if err := readJSON(w, r, 16<<10, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	account, err := store.ValidateWhitelistUsername(request.Username)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_username", err.Error())
		return
	}
	request.Label = strings.TrimSpace(request.Label)
	request.Reason = strings.TrimSpace(request.Reason)
	if request.Reason == "" || len(request.Reason) > 500 || len(request.Label) > 200 {
		writeError(w, http.StatusBadRequest, "invalid_request", "reason is required and fields must be bounded")
		return
	}
	enabled := true
	if request.Enabled != nil {
		enabled = *request.Enabled
	}
	entry, err := s.Store.CreateUserWhitelist(r.Context(), store.UserWhitelistEntry{
		Username:  account,
		Label:     request.Label,
		Reason:    request.Reason,
		Enabled:   enabled,
		CreatedBy: username,
		CreatedAt: s.Now(),
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "duplicate_username", "user whitelist entry already exists")
		} else {
			writeError(w, http.StatusInternalServerError, "internal_error", "could not save user whitelist entry")
		}
		return
	}
	s.audit(r.Context(), username, "user_whitelist.create", entry.ID, "allowed", map[string]any{
		"username": entry.Username,
		"label":    entry.Label,
		"enabled":  entry.Enabled,
		"reason":   entry.Reason,
	})
	writeJSON(w, http.StatusCreated, entry)
}

func (s *server) deleteUserWhitelistEntry(w http.ResponseWriter, r *http.Request, username string) {
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "invalid_whitelist_id", "whitelist id must be a UUID")
		return
	}
	var request struct {
		Reason string `json:"reason"`
	}
	if err := readJSON(w, r, 16<<10, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "reason is required")
		return
	}
	request.Reason = strings.TrimSpace(request.Reason)
	if request.Reason == "" || len(request.Reason) > 500 {
		writeError(w, http.StatusBadRequest, "invalid_request", "reason is required and must not exceed 500 bytes")
		return
	}
	result, err := s.Store.DeleteUserWhitelist(r.Context(), id, username, request.Reason, s.Now())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user whitelist entry not found")
		} else {
			writeError(w, http.StatusInternalServerError, "internal_error", "could not delete user whitelist entry")
		}
		return
	}
	s.audit(r.Context(), username, "user_whitelist.delete", result.Entry.ID, "allowed", map[string]any{
		"username":        result.Entry.Username,
		"label":           result.Entry.Label,
		"enabled":         result.Entry.Enabled,
		"existing_reason": result.Entry.Reason,
		"reason":          result.DeleteReason,
	})
	w.WriteHeader(http.StatusNoContent)
}
