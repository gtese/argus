package httpapi

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/store"
)

const gatewaySummaryMaxAge = 180 * 24 * time.Hour

func (s *server) requireGatewayClient(w http.ResponseWriter, r *http.Request) (store.Device, bool) {
	if r.Header.Get("X-Argus-Client-Verify") != "SUCCESS" {
		writeError(w, http.StatusUnauthorized, "mtls_required", "verified client certificate required")
		return store.Device{}, false
	}
	clientID := normalizeCN(r.Header.Get("X-Argus-Client-CN"))
	if !uuidPattern.MatchString(clientID) {
		writeError(w, http.StatusUnauthorized, "mtls_required", "client identity missing")
		return store.Device{}, false
	}
	device, err := s.Store.GetDevice(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unknown_gateway", "gateway is not enrolled")
		return store.Device{}, false
	}
	if device.Role != store.DeviceRoleGateway {
		writeError(w, http.StatusForbidden, "role_forbidden", "gateway observations require a gateway enrollment")
		return store.Device{}, false
	}
	certFingerprint, err := clientCertificateFingerprint(r)
	if err != nil || certFingerprint != "" && !strings.EqualFold(certFingerprint, device.CertificateFingerprint) {
		writeError(w, http.StatusForbidden, "certificate_mismatch", "client certificate does not match enrolled gateway")
		return store.Device{}, false
	}
	return device, true
}

func (s *server) gatewayHeartbeat(w http.ResponseWriter, r *http.Request) {
	device, ok := s.requireGatewayClient(w, r)
	if !ok {
		return
	}
	if err := s.Store.TouchGateway(r.Context(), device.ID, s.Now()); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not record gateway heartbeat")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) ingestGatewayBatch(w http.ResponseWriter, r *http.Request) {
	device, ok := s.requireGatewayClient(w, r)
	if !ok {
		return
	}
	var batch v1.GatewayBatch
	if err := readJSON(w, r, 2<<20, &batch); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid gateway summary batch")
		return
	}
	if err := batch.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_batch", err.Error())
		return
	}
	if batch.GatewayID != device.ID {
		writeError(w, http.StatusForbidden, "identity_mismatch", "client certificate does not match gateway")
		return
	}
	expectedHash, err := v1.GatewayChainHash(batch.PrevChainHash, batch.Summaries)
	if err != nil || expectedHash != batch.BatchHash {
		writeError(w, http.StatusBadRequest, "batch_hash_mismatch", "gateway batch hash is invalid")
		return
	}
	if err := v1.VerifyBatchSignature(device.PublicKeyPEM, batch.BatchHash, batch.Signature); err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_signature", "gateway batch signature is invalid")
		return
	}
	now := s.Now()
	for _, summary := range batch.Summaries {
		if summary.CollectedAt.After(now.Add(5*time.Minute)) ||
			summary.CollectedAt.Before(now.Add(-gatewaySummaryMaxAge)) {
			writeError(w, http.StatusBadRequest, "invalid_timestamp", "gateway summary time is outside the accepted window")
			return
		}
	}
	result, err := s.Store.AcceptGatewayBatch(r.Context(), device.ID, batch, now)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrInvalidRole):
			writeError(w, http.StatusForbidden, "role_forbidden", "gateway observations require a gateway enrollment")
		case errors.Is(err, store.ErrChainMismatch), errors.Is(err, store.ErrBatchConflict):
			writeError(w, http.StatusConflict, "chain_conflict", "gateway batch continuity or idempotency failed")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "could not store gateway summaries")
		}
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *server) listGatewaySummaries(w http.ResponseWriter, r *http.Request, _ string) {
	query := store.GatewaySummaryQuery{
		SourceDeviceID:   strings.TrimSpace(r.URL.Query().Get("source_device_id")),
		CorrelationState: strings.ToLower(strings.TrimSpace(r.URL.Query().Get("correlation_state"))),
		Action:           strings.ToLower(strings.TrimSpace(r.URL.Query().Get("action"))),
		Domain:           strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain"))),
		Limit:            100,
	}
	if query.SourceDeviceID != "" && !uuidPattern.MatchString(query.SourceDeviceID) {
		writeError(w, http.StatusBadRequest, "invalid_source_device_id", "source_device_id must be a UUID")
		return
	}
	if query.CorrelationState != "" {
		switch query.CorrelationState {
		case store.GatewayCorrelationMatched, store.GatewayCorrelationUnmatched, store.GatewayCorrelationAmbiguous:
		default:
			writeError(w, http.StatusBadRequest, "invalid_correlation_state", "unsupported correlation state")
			return
		}
	}
	if query.Action != "" && query.Action != v1.GatewayActionAllowed && query.Action != v1.GatewayActionBlocked {
		writeError(w, http.StatusBadRequest, "invalid_action", "action must be allowed or blocked")
		return
	}
	if query.Domain != "" {
		if err := v1.ValidateGatewayDestination(query.Domain, ""); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_domain", "domain must be a normalized DNS name")
			return
		}
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 200 {
			writeError(w, http.StatusBadRequest, "invalid_limit", "limit must be between 1 and 200")
			return
		}
		query.Limit = value
	}
	summaries, err := s.Store.ListGatewaySummaries(r.Context(), query)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list gateway summaries")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"summaries": summaries, "count": len(summaries), "generated_at": s.Now().UTC(),
	})
}

func (s *server) gatewayCoverage(w http.ResponseWriter, r *http.Request, _ string) {
	coverage, err := s.Store.GatewayCoverage(r.Context(), s.Now(), s.OfflineAfter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load gateway coverage")
		return
	}
	writeJSON(w, http.StatusOK, coverage)
}
