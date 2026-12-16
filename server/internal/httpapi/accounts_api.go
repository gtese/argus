package httpapi

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/gtese/argus/server/internal/store"
)

// enrichAlertAccounts presents resolved directory identities without rewriting
// the original alert or its evidence. Accounts are keyed by device and UID so
// the same numeric UID on another server cannot change attribution.
func (s *server) enrichAlertAccounts(ctx context.Context, alerts []store.Alert) {
	accounts, err := s.Store.ListAccounts(ctx, store.AccountQuery{Limit: 1000})
	if err != nil {
		return
	}
	type accountKey struct {
		device string
		value  string
	}
	byUID := make(map[accountKey]store.Account, len(accounts))
	byName := make(map[accountKey]store.Account, len(accounts))
	for _, account := range accounts {
		if account.AccountSource == store.AccountSourceUnknown || account.Username == "" {
			continue
		}
		uidKey := accountKey{device: account.DeviceID, value: strconv.FormatUint(uint64(account.UID), 10)}
		nameKey := accountKey{device: account.DeviceID, value: strings.ToLower(account.Username)}
		byUID[uidKey] = account
		byName[nameKey] = account
	}
	for index := range alerts {
		actor := strings.TrimSpace(alerts[index].Actor)
		if actor == "" {
			continue
		}
		var account store.Account
		var found bool
		if uid := strings.TrimPrefix(actor, "uid:"); uid != actor {
			account, found = byUID[accountKey{device: alerts[index].DeviceID, value: uid}]
		} else {
			account, found = byName[accountKey{device: alerts[index].DeviceID, value: strings.ToLower(actor)}]
		}
		if !found {
			continue
		}
		alerts[index].Actor = account.Username
		alerts[index].ActorAccountSource = account.AccountSource
	}
}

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
