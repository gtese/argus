package httpapi

import (
	"net/http"
	"strings"
	"time"

	"github.com/gtese/argus/server/internal/store"
)

func (s *server) remoteTransferSummary(w http.ResponseWriter, r *http.Request, _ string) {
	query := store.RemoteSummaryQuery{
		Until:    s.Now().UTC(),
		DeviceID: strings.TrimSpace(r.URL.Query().Get("device_id")),
		Risk:     strings.TrimSpace(r.URL.Query().Get("risk")),
		Search:   strings.TrimSpace(r.URL.Query().Get("q")),
	}
	if query.DeviceID != "" && !uuidPattern.MatchString(query.DeviceID) {
		writeError(w, http.StatusBadRequest, "invalid_device_id", "device_id must be a UUID")
		return
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("since")); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_since", "since must be an RFC3339 timestamp")
			return
		}
		query.Since = parsed.UTC()
	}
	summary, err := s.Store.SummarizeRemoteTransfers(r.Context(), query)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not summarize remote transfers")
		return
	}
	writeJSON(w, http.StatusOK, summary)
}
