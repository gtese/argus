package httpapi

import (
	"net/http"
	"strings"

	"github.com/gtese/argus/server/internal/store"
)

func (s *server) listAccounts(w http.ResponseWriter, r *http.Request, _ string) {
	deviceID := strings.TrimSpace(r.URL.Query().Get("device_id"))
	if deviceID != "" && !uuidPattern.MatchString(deviceID) {
		writeError(w, http.StatusBadRequest, "invalid_device_id", "device_id must be a UUID")
		return
	}
	source := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("source")))
	if source != "" && !store.IsValidAccountSourceFilter(source) {
		writeError(w, http.StatusBadRequest, "invalid_account_source", "source must be local, ad, nss, or unknown")
		return
	}
	search := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(search) > 128 || strings.ContainsAny(search, "\x00\r\n") {
		writeError(w, http.StatusBadRequest, "invalid_search", "q must not exceed 128 bytes or contain control characters")
		return
	}
	accounts, err := s.Store.ListAccounts(r.Context(), store.AccountQuery{
		DeviceID: deviceID, Source: source, Search: search, Limit: queryLimit(r, 200, 1000),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list accounts")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"accounts": accounts})
}
