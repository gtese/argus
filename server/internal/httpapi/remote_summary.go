package httpapi

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gtese/argus/server/internal/store"
)

func (s *server) remoteScope(w http.ResponseWriter, r *http.Request) (store.RemoteSummaryQuery, bool) {
	query := store.RemoteSummaryQuery{
		Until:    s.Now().UTC(),
		DeviceID: strings.TrimSpace(r.URL.Query().Get("device_id")),
		Risk:     strings.TrimSpace(r.URL.Query().Get("risk")),
		Search:   strings.TrimSpace(r.URL.Query().Get("q")),
	}
	if query.DeviceID != "" && !uuidPattern.MatchString(query.DeviceID) {
		writeError(w, http.StatusBadRequest, "invalid_device_id", "device_id must be a UUID")
		return query, false
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("since")); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_since", "since must be an RFC3339 timestamp")
			return query, false
		}
		query.Since = parsed.UTC()
	}
	return query, true
}

func (s *server) remoteTransferSummary(w http.ResponseWriter, r *http.Request, _ string) {
	query, ok := s.remoteScope(w, r)
	if !ok {
		return
	}
	summary, err := s.Store.SummarizeRemoteTransfers(r.Context(), query)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not summarize remote transfers")
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (s *server) remoteTransfers(w http.ResponseWriter, r *http.Request, _ string) {
	scope, ok := s.remoteScope(w, r)
	if !ok {
		return
	}
	params := r.URL.Query()
	get := func(key string) string { return strings.TrimSpace(params.Get(key)) }
	q := store.RemoteListQuery{RemoteSummaryQuery: scope, Group: get("group"), Sort: get("sort"), Limit: 25,
		Account: strings.ToLower(get("account")), Protocol: strings.ToLower(get("protocol")), Target: get("target"),
		File: get("file"), Process: get("process"), Session: get("session")}
	invalid := func(field string) { writeError(w, http.StatusBadRequest, "invalid_filter", "invalid "+field) }
	if !slices.Contains([]string{"", "session", "account", "protocol", "event"}, q.Group) || (q.Group == "event" && q.Session == "") {
		invalid("group or session")
		return
	}
	if !slices.Contains([]string{"", "time", "bytes"}, q.Sort) {
		invalid("sort")
		return
	}
	if raw := get("until"); raw != "" {
		at, err := time.Parse(time.RFC3339, raw)
		if err != nil || at.After(scope.Until) {
			invalid("until")
			return
		}
		q.Until = at.UTC()
	}
	if q.Since.After(q.Until) {
		invalid("time range")
		return
	}
	for key, dst := range map[string]*int{"limit": &q.Limit, "offset": &q.Offset} {
		if val := get(key); val != "" {
			n, err := strconv.ParseInt(val, 10, 32)
			if err != nil || n < 0 || (key == "limit" && (n < 1 || n > 100)) {
				invalid(key)
				return
			}
			*dst = int(n)
		}
	}
	for key, dst := range map[string]**int64{"min_bytes": &q.MinBytes, "max_bytes": &q.MaxBytes} {
		if val := get(key); val != "" {
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil || n < 0 {
				invalid(key)
				return
			}
			*dst = &n
		}
	}
	if q.MinBytes != nil && q.MaxBytes != nil && *q.MinBytes > *q.MaxBytes {
		invalid("volume range")
		return
	}
	page, err := s.Store.ListRemoteTransfers(r.Context(), q)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list remote transfers")
		return
	}
	writeJSON(w, http.StatusOK, page)
}
