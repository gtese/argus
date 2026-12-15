package httpapi

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/gtese/argus/server/internal/fingerprint"
	"github.com/gtese/argus/server/internal/store"
)

func (s *server) fingerprintStore() (store.FingerprintStore, bool) {
	repository, ok := s.Store.(store.FingerprintStore)
	return repository, ok
}

func (s *server) archiveStore() (store.ArchiveStore, bool) {
	repository, ok := s.Store.(store.ArchiveStore)
	return repository, ok
}

func (s *server) listFingerprintBundles(w http.ResponseWriter, r *http.Request, _ string) {
	repository, ok := s.fingerprintStore()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "fingerprint storage is unavailable")
		return
	}
	limit, ok := boundedQueryLimit(w, r, 50, 500)
	if !ok {
		return
	}
	bundles, err := repository.ListFingerprintBundles(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list fingerprint bundles")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bundles": bundles})
}

func (s *server) importFingerprintBundle(w http.ResponseWriter, r *http.Request, username string) {
	if s.Fingerprints == nil {
		writeError(w, http.StatusServiceUnavailable, "fingerprint_verifier_disabled", "fingerprint import public key is not configured")
		return
	}
	repository, ok := s.fingerprintStore()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "fingerprint storage is unavailable")
		return
	}
	var bundle fingerprint.Bundle
	if err := readJSON(w, r, 8<<20, &bundle); err != nil {
		s.audit(r.Context(), username, "fingerprints.import", "", "denied", map[string]any{"reason": "invalid_request"})
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid fingerprint bundle")
		return
	}
	verified, payloadHash, err := s.Fingerprints.Verify(bundle)
	if err != nil {
		s.audit(r.Context(), username, "fingerprints.import", "", "denied", map[string]any{"reason": "verification_failed"})
		writeError(w, http.StatusBadRequest, "invalid_bundle", err.Error())
		return
	}
	if len(s.FingerprintKeyIDs) > 0 {
		if _, allowed := s.FingerprintKeyIDs[verified.KeyID]; !allowed {
			s.audit(r.Context(), username, "fingerprints.import", "", "denied", map[string]any{
				"reason": "key_id_not_allowed", "key_id": verified.KeyID,
			})
			writeError(w, http.StatusBadRequest, "key_id_not_allowed", "fingerprint key id is not in the active offline-key configuration")
			return
		}
	}
	id, err := store.NewID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not allocate bundle id")
		return
	}
	now := s.Now().UTC()
	record := store.FingerprintBundle{
		ID: id, Version: verified.Version, KeyID: verified.KeyID,
		Algorithm: verified.Algorithm, IssuedAt: verified.IssuedAt,
		Digests: verified.Digests, DigestCount: len(verified.Digests),
		PayloadSHA256: payloadHash, Signature: verified.Signature,
		ImportedBy: username, ImportedAt: now,
	}
	if err := repository.SaveFingerprintBundle(r.Context(), record); err != nil {
		if errors.Is(err, store.ErrConflict) {
			s.audit(r.Context(), username, "fingerprints.import", record.Version, "denied", map[string]any{"reason": "duplicate_version"})
			writeError(w, http.StatusConflict, "duplicate_version", "fingerprint bundle version already exists")
		} else {
			s.audit(r.Context(), username, "fingerprints.import", record.Version, "failed", map[string]any{"reason": "storage_error"})
			writeError(w, http.StatusInternalServerError, "internal_error", "could not save fingerprint bundle")
		}
		return
	}
	s.audit(r.Context(), username, "fingerprints.import", record.ID, "allowed", map[string]any{
		"version": record.Version, "key_id": record.KeyID, "algorithm": record.Algorithm,
		"digest_count": record.DigestCount, "payload_sha256": record.PayloadSHA256,
	})
	record.Digests = nil
	writeJSON(w, http.StatusCreated, record)
}

func (s *server) currentFingerprintBundle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Argus-Client-Verify") != "SUCCESS" || normalizeCN(r.Header.Get("X-Argus-Client-CN")) == "" {
		writeError(w, http.StatusUnauthorized, "mtls_required", "verified client certificate required")
		return
	}
	repository, ok := s.fingerprintStore()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "fingerprint storage is unavailable")
		return
	}
	bundle, err := repository.CurrentFingerprintBundle(r.Context())
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "no fingerprint bundle is available")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load fingerprint bundle")
		return
	}
	writeJSON(w, http.StatusOK, bundle)
}

func (s *server) archiveStatus(w http.ResponseWriter, r *http.Request, _ string) {
	if s.Archive == nil {
		writeError(w, http.StatusServiceUnavailable, "archive_disabled", "archive worker is not configured")
		return
	}
	status, err := s.Archive.Status(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load archive status")
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *server) listArchiveSegments(w http.ResponseWriter, r *http.Request, _ string) {
	if s.Archive == nil {
		writeError(w, http.StatusServiceUnavailable, "archive_disabled", "archive worker is not configured")
		return
	}
	limit, ok := boundedQueryLimit(w, r, 100, 500)
	if !ok {
		return
	}
	segments, err := s.Archive.Segments(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list archive segments")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"segments": segments})
}

func (s *server) runArchive(w http.ResponseWriter, r *http.Request, username string) {
	if s.Archive == nil {
		writeError(w, http.StatusServiceUnavailable, "archive_disabled", "archive worker is not configured")
		return
	}
	var request struct {
		DryRun *bool `json:"dry_run"`
	}
	if err := readOptionalJSON(w, r, 16<<10, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid archive request")
		return
	}
	run, err := s.Archive.Run(r.Context(), request.DryRun)
	s.audit(r.Context(), username, "archive.run", "retention", map[bool]string{true: "allowed", false: "failed"}[err == nil], map[string]any{
		"dry_run": run.DryRun, "segments": run.Segments, "events": run.EventsArchived,
		"segments_purged": run.SegmentsPurged,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "archive_failed", run.Error)
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (s *server) verifyArchiveSegment(w http.ResponseWriter, r *http.Request, username string) {
	if s.Archive == nil {
		writeError(w, http.StatusServiceUnavailable, "archive_disabled", "archive worker is not configured")
		return
	}
	id := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	if !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "invalid_segment_id", "segment id must be a UUID")
		return
	}
	segment, err := s.Archive.VerifySegment(r.Context(), id)
	if err != nil {
		s.audit(r.Context(), username, "archive.verify", id, "failed", nil)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "archive segment not found")
		} else {
			writeError(w, http.StatusBadRequest, "verification_failed", "archive integrity verification failed")
		}
		return
	}
	s.audit(r.Context(), username, "archive.verify", id, "allowed", map[string]any{
		"event_count": segment.EventCount, "cipher_sha256": segment.CipherSHA256,
		"chain_hash": segment.ChainHash,
	})
	writeJSON(w, http.StatusOK, segment)
}

func boundedQueryLimit(w http.ResponseWriter, r *http.Request, fallback, maximum int) (int, bool) {
	limit := fallback
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > maximum {
			writeError(w, http.StatusBadRequest, "invalid_limit", "limit is outside the allowed range")
			return 0, false
		}
		limit = parsed
	}
	return limit, true
}
