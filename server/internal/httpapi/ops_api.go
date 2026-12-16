package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gtese/argus/server/internal/delivery"
	"github.com/gtese/argus/server/internal/store"
)

var usernamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)

func (s *server) scanScopes(w http.ResponseWriter, _ *http.Request, _ string) {
	if s.Scanner == nil {
		writeError(w, http.StatusServiceUnavailable, "scan_unavailable", "scanning is not configured")
		return
	}
	cfg := s.Scanner.Config()
	scopes := make([]string, 0, len(cfg.AllowedCIDRs))
	for _, prefix := range cfg.AllowedCIDRs {
		scopes = append(scopes, prefix.String())
	}
	excluded := make([]string, 0, len(cfg.Excluded))
	for addr := range cfg.Excluded {
		excluded = append(excluded, addr.String())
	}
	sort.Strings(excluded)
	ports := append([]int(nil), cfg.Ports...)
	writeJSON(w, http.StatusOK, map[string]any{
		"scopes": scopes, "excluded_ips": excluded, "platform_ip": cfg.PlatformIP.String(),
		"ports": ports, "max_hosts": cfg.MaxHosts, "rate_per_second": cfg.RatePerSec,
	})
}

func (s *server) createScanRun(w http.ResponseWriter, r *http.Request, username string) {
	if s.Scanner == nil || s.Ops == nil {
		writeError(w, http.StatusServiceUnavailable, "scan_unavailable", "scanning is not configured")
		return
	}
	var request struct {
		ScopeCIDR string `json:"scope_cidr"`
	}
	if err := readJSON(w, r, 8<<10, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	if strings.TrimSpace(request.ScopeCIDR) == "" {
		request.ScopeCIDR = s.Scanner.Config().AllowedCIDRs[0].String()
	}
	prefix, err := s.Scanner.ValidateScope(request.ScopeCIDR)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_scope", err.Error())
		return
	}
	if !s.Scanner.TryAcquire() {
		writeError(w, http.StatusTooManyRequests, "scan_in_progress", "another scan run is active")
		return
	}
	acquired := true
	defer func() {
		if acquired {
			s.Scanner.Release()
		}
	}()
	id, err := store.NewID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not create scan id")
		return
	}
	run := store.ScanRun{ID: id, ScopeCIDR: prefix.String(), Status: "queued", RequestedBy: username, CreatedAt: s.Now()}
	if err := s.Ops.CreateScanRun(r.Context(), run); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not save scan run")
		return
	}
	s.audit(r.Context(), username, "scan.start", run.ID, "allowed", map[string]any{"scope_cidr": run.ScopeCIDR})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		s.Scanner.Run(ctx, s.Ops, run)
	}()
	acquired = false
	writeJSON(w, http.StatusAccepted, run)
}

func (s *server) listScanRuns(w http.ResponseWriter, r *http.Request, _ string) {
	if s.Ops == nil {
		writeError(w, http.StatusServiceUnavailable, "scan_unavailable", "scanning is not configured")
		return
	}
	limit := queryLimit(r, 20, 100)
	runs, err := s.Ops.ListScanRuns(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list scan runs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}

func (s *server) getScanRun(w http.ResponseWriter, r *http.Request, _ string) {
	if s.Ops == nil {
		writeError(w, http.StatusServiceUnavailable, "scan_unavailable", "scanning is not configured")
		return
	}
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "invalid_run_id", "run id must be a UUID")
		return
	}
	run, err := s.Ops.GetScanRun(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "scan run not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load scan run")
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (s *server) listScanHosts(w http.ResponseWriter, r *http.Request, _ string) {
	if s.Ops == nil {
		writeError(w, http.StatusServiceUnavailable, "scan_unavailable", "scanning is not configured")
		return
	}
	runID := strings.TrimSpace(r.URL.Query().Get("run_id"))
	if !uuidPattern.MatchString(runID) {
		writeError(w, http.StatusBadRequest, "invalid_run_id", "run_id must be a UUID")
		return
	}
	hosts, err := s.Ops.ListScanHosts(r.Context(), runID, queryLimit(r, 500, 1000))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list scan hosts")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": hosts})
}

func (s *server) listCredentials(w http.ResponseWriter, r *http.Request, _ string) {
	if s.Ops == nil {
		writeError(w, http.StatusServiceUnavailable, "credentials_unavailable", "credential vault is not configured")
		return
	}
	items, err := s.Ops.ListCredentials(r.Context(), queryLimit(r, 100, 500))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list credentials")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"credentials": items})
}

func (s *server) deleteCredential(w http.ResponseWriter, r *http.Request, username string) {
	if s.Ops == nil {
		writeError(w, http.StatusServiceUnavailable, "credentials_unavailable", "credential vault is not configured")
		return
	}
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "invalid_credential_id", "credential id must be a UUID")
		return
	}
	var request struct {
		Reason string `json:"reason"`
	}
	if err := readJSON(w, r, 8<<10, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "reason is required")
		return
	}
	request.Reason = strings.TrimSpace(request.Reason)
	if request.Reason == "" || len(request.Reason) > 500 {
		writeError(w, http.StatusBadRequest, "invalid_request", "reason is required and must not exceed 500 bytes")
		return
	}
	credential, err := s.Ops.GetCredential(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "credential not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load credential")
		return
	}
	if err := s.Ops.DeleteCredential(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "credential not found")
		} else {
			writeError(w, http.StatusInternalServerError, "internal_error", "could not delete credential")
		}
		return
	}
	s.audit(r.Context(), username, "credential.delete", id, "allowed", map[string]any{"reason": request.Reason})
	now := s.Now()
	if s.Store != nil {
		if _, alertErr := s.Store.UpsertAlert(r.Context(), store.Alert{
			DedupeKey: "credential_revoked:" + id, Kind: "credential_revoked", Severity: "medium",
			Title:   "Administrative credential revoked",
			Message: fmt.Sprintf("Saved credential %q for %s was deleted", credential.Label, credential.Host),
			Subject: credential.Username, Resource: credential.Host,
			Evidence: map[string]any{
				"credential_id": id, "label": credential.Label, "host": credential.Host,
				"username": credential.Username, "reason": request.Reason, "revoked_by": username,
			},
			OccurrenceCount: 1,
		}, now, 24*time.Hour); alertErr != nil {
			writeError(w, http.StatusInternalServerError, "alert_audit_failed", "credential was deleted but the revocation alert could not be recorded")
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) setCredentialReuse(w http.ResponseWriter, r *http.Request, username string) {
	if s.Ops == nil {
		writeError(w, http.StatusServiceUnavailable, "deployment_unavailable", "credential management is unavailable")
		return
	}
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "invalid_credential_id", "credential id must be a UUID")
		return
	}
	var request struct {
		Allowed bool   `json:"allowed"`
		Reason  string `json:"reason"`
	}
	if err := readJSON(w, r, 32<<10, &request); err != nil || strings.TrimSpace(request.Reason) == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "allowed and a non-empty reason are required")
		return
	}
	current, err := s.Ops.GetCredential(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "credential not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load credential")
		return
	}
	updated, err := s.Ops.SetCredentialReuseAllowed(r.Context(), id, request.Allowed, s.Now())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not update credential reuse scope")
		return
	}
	if err := s.writeAudit(r.Context(), username, "credential.reuse_scope", id, "allowed", map[string]any{
		"host": current.Host, "username": current.Username,
		"reuse_allowed": request.Allowed, "reason": strings.TrimSpace(request.Reason),
	}); err != nil {
		_, _ = s.Ops.SetCredentialReuseAllowed(context.Background(), id, current.ReuseAllowed, s.Now())
		writeError(w, http.StatusInternalServerError, "audit_unavailable", "credential reuse scope was not changed because the audit record could not be saved")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

type credentialMaterial struct {
	AuthType     string `json:"auth_type"`
	Password     string `json:"password"`
	PrivateKey   string `json:"private_key"`
	Passphrase   string `json:"passphrase"`
	SudoMode     string `json:"sudo_mode"`
	SudoPassword string `json:"sudo_password"`
	RotateReason string `json:"reason"`
}

func (s *server) rotateCredential(w http.ResponseWriter, r *http.Request, username string) {
	if s.Ops == nil || s.Vault == nil {
		writeError(w, http.StatusServiceUnavailable, "vault_unavailable", "credential vault is not configured")
		return
	}
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "invalid_credential_id", "credential id must be a UUID")
		return
	}
	current, err := s.Ops.GetCredential(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "credential not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load credential")
		return
	}
	var request credentialMaterial
	if err := readJSON(w, r, 128<<10, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	request.AuthType = strings.ToLower(strings.TrimSpace(request.AuthType))
	request.SudoMode = strings.ToLower(strings.TrimSpace(request.SudoMode))
	secret, sudoPassword, err := validateCredentialMaterial(request.AuthType, request.Password, request.PrivateKey, request.Passphrase, request.SudoMode, request.SudoPassword)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_credentials", err.Error())
		return
	}
	defer zeroStringBytes(secret, sudoPassword)
	ciphertext, nonce, err := s.Vault.Encrypt(id, secret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not protect credential")
		return
	}
	var sudoCipher, sudoNonce []byte
	if len(sudoPassword) > 0 {
		sudoCipher, sudoNonce, err = s.Vault.Encrypt(id+":sudo", sudoPassword)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "could not protect sudo credential")
			return
		}
	}
	now := s.Now()
	current.AuthType, current.SudoMode = request.AuthType, request.SudoMode
	current.SecretCiphertext, current.SecretNonce = ciphertext, nonce
	current.SudoCiphertext, current.SudoNonce = sudoCipher, sudoNonce
	current.RotatedAt = &now
	if err := s.Ops.RotateCredential(r.Context(), current); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not rotate credential")
		return
	}
	s.audit(r.Context(), username, "credential.rotate", id, "allowed", map[string]any{"reason": strings.TrimSpace(request.RotateReason)})
	writeJSON(w, http.StatusOK, current)
}

func (s *server) createDeployment(w http.ResponseWriter, r *http.Request, username string) {
	if s.Ops == nil || s.Scanner == nil || s.Deployer == nil {
		writeError(w, http.StatusServiceUnavailable, "deployment_unavailable", "agent deployment is not configured")
		return
	}
	var request struct {
		Host                 string `json:"host"`
		Port                 int    `json:"port"`
		Username             string `json:"username"`
		AuthType             string `json:"auth_type"`
		Password             string `json:"password"`
		PrivateKey           string `json:"private_key"`
		Passphrase           string `json:"passphrase"`
		SudoMode             string `json:"sudo_mode"`
		SudoPassword         string `json:"sudo_password"`
		HostKeyFingerprint   string `json:"host_key_fingerprint"`
		ConfirmHostKey       bool   `json:"confirm_host_key"`
		SaveCredential       bool   `json:"save_credential"`
		Label                string `json:"label"`
		CredentialID         string `json:"credential_id"`
		AllowCredentialReuse bool   `json:"allow_credential_reuse"`
		SaveReusable         bool   `json:"save_reusable"`
	}
	if err := readJSON(w, r, 192<<10, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	request.AuthType = strings.ToLower(strings.TrimSpace(request.AuthType))
	request.SudoMode = strings.ToLower(strings.TrimSpace(request.SudoMode))
	address, err := netip.ParseAddr(strings.TrimSpace(request.Host))
	if err != nil || !address.Is4() || !s.Scanner.AllowsAddress(address.String()) {
		writeError(w, http.StatusBadRequest, "invalid_host", "host must be a scanned IPv4 address inside the registered scan allowlist")
		return
	}
	if request.Port == 0 {
		request.Port = 22
	}
	if request.Port < 1 || request.Port > 65535 || !usernamePattern.MatchString(request.Username) {
		writeError(w, http.StatusBadRequest, "invalid_target", "SSH port or username is invalid")
		return
	}
	if !request.ConfirmHostKey || !strings.HasPrefix(request.HostKeyFingerprint, "SHA256:") {
		writeError(w, http.StatusBadRequest, "host_key_confirmation_required", "confirm the scanned SSH host key fingerprint")
		return
	}
	scanned, err := s.Ops.LatestScannedHost(r.Context(), address.String())
	if err != nil || !scanned.SSHOpen || scanned.SSHHostKeyFingerprint != request.HostKeyFingerprint {
		writeError(w, http.StatusBadRequest, "host_key_mismatch", "host key does not match the latest confirmed scan result")
		return
	}

	jobID, err := store.NewID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not create deployment id")
		return
	}
	now := s.Now()
	job := store.DeploymentJob{
		ID: jobID, Host: address.String(), Port: request.Port, Username: request.Username,
		AuthType: request.AuthType, SudoMode: request.SudoMode,
		ExpectedHostKeyFP: request.HostKeyFingerprint, Status: "queued", Phase: "requested",
		CreatedBy: username, CreatedAt: now,
	}
	var credential delivery.Credential
	credentialReused := false
	credentialSourceHost := ""
	if strings.TrimSpace(request.CredentialID) != "" {
		if s.Vault == nil {
			writeError(w, http.StatusServiceUnavailable, "vault_unavailable", "saved credentials are unavailable")
			return
		}
		saved, getErr := s.Ops.GetCredential(r.Context(), strings.TrimSpace(request.CredentialID))
		if getErr != nil {
			writeError(w, http.StatusBadRequest, "invalid_credential", "saved credential was not found")
			return
		}
		sameTarget := saved.Host == job.Host
		if saved.Port != job.Port || saved.Username != job.Username ||
			(!sameTarget && (!saved.ReuseAllowed || !request.AllowCredentialReuse)) {
			message := "saved credential belongs to another target"
			if !sameTarget && !saved.ReuseAllowed {
				message = "saved credential is restricted to its original host; enable reuse scope first"
			} else if !sameTarget && saved.Port == job.Port && saved.Username == job.Username {
				message = "saved credential belongs to another host; explicit reuse confirmation is required"
			}
			writeError(w, http.StatusBadRequest, "credential_target_mismatch", message)
			return
		}
		credentialReused = !sameTarget
		credentialSourceHost = saved.Host
		secret, decryptErr := s.Vault.Decrypt(saved.ID, saved.SecretCiphertext, saved.SecretNonce)
		if decryptErr != nil {
			writeError(w, http.StatusInternalServerError, "vault_error", "could not decrypt saved credential")
			return
		}
		var sudo []byte
		if len(saved.SudoCiphertext) > 0 {
			sudo, decryptErr = s.Vault.Decrypt(saved.ID+":sudo", saved.SudoCiphertext, saved.SudoNonce)
			if decryptErr != nil {
				zeroStringBytes(secret)
				writeError(w, http.StatusInternalServerError, "vault_error", "could not decrypt saved credential")
				return
			}
		}
		credential = delivery.Credential{
			Host: job.Host, Port: job.Port, Username: job.Username, AuthType: saved.AuthType,
			Secret: secret, SudoMode: saved.SudoMode, SudoPassword: sudo,
		}
		job.AuthType, job.SudoMode = saved.AuthType, saved.SudoMode
		job.SavedCredentialID = saved.ID
	} else {
		secret, sudo, validateErr := validateCredentialMaterial(request.AuthType, request.Password, request.PrivateKey, request.Passphrase, request.SudoMode, request.SudoPassword)
		if validateErr != nil {
			writeError(w, http.StatusBadRequest, "invalid_credentials", validateErr.Error())
			return
		}
		credential = delivery.Credential{
			Host: job.Host, Port: job.Port, Username: job.Username, AuthType: request.AuthType,
			Secret: secret, SudoMode: request.SudoMode, SudoPassword: sudo,
		}
		if request.SaveCredential {
			if s.Vault == nil {
				credential.Clear()
				writeError(w, http.StatusServiceUnavailable, "vault_unavailable", "credential vault is not configured")
				return
			}
			credentialID, idErr := store.NewID()
			if idErr != nil {
				credential.Clear()
				writeError(w, http.StatusInternalServerError, "internal_error", "could not create credential id")
				return
			}
			cipher, nonce, encErr := s.Vault.Encrypt(credentialID, credential.Secret)
			if encErr != nil {
				credential.Clear()
				writeError(w, http.StatusInternalServerError, "internal_error", "could not protect credential")
				return
			}
			var sudoCipher, sudoNonce []byte
			if len(credential.SudoPassword) > 0 {
				sudoCipher, sudoNonce, encErr = s.Vault.Encrypt(credentialID+":sudo", credential.SudoPassword)
				if encErr != nil {
					credential.Clear()
					writeError(w, http.StatusInternalServerError, "internal_error", "could not protect sudo credential")
					return
				}
			}
			label := strings.TrimSpace(request.Label)
			if label == "" {
				label = job.Host
			}
			saved := store.SavedCredential{
				ID: credentialID, Label: label, Host: job.Host, Port: job.Port, Username: job.Username,
				AuthType: job.AuthType, SudoMode: job.SudoMode, SecretCiphertext: cipher, SecretNonce: nonce,
				ReuseAllowed:   request.SaveReusable,
				SudoCiphertext: sudoCipher, SudoNonce: sudoNonce, CreatedBy: username, CreatedAt: now,
			}
			if err := s.Ops.CreateCredential(r.Context(), saved); err != nil {
				credential.Clear()
				writeError(w, http.StatusInternalServerError, "internal_error", "could not save credential")
				return
			}
			job.SavedCredentialID = credentialID
			s.audit(r.Context(), username, "credential.save", credentialID, "allowed", map[string]any{"host": job.Host, "port": job.Port})
		}
	}
	rawToken, tokenHash, err := randomToken(32)
	if err != nil {
		credential.Clear()
		writeError(w, http.StatusInternalServerError, "internal_error", "could not create enrollment token")
		return
	}
	if err := s.Store.CreateEnrollmentToken(r.Context(), store.EnrollmentToken{
		TokenHash: tokenHash, Label: "deployment:" + job.ID, CreatedBy: username,
		ExpiresAt: s.Now().Add(15 * time.Minute),
	}); err != nil {
		credential.Clear()
		writeError(w, http.StatusInternalServerError, "internal_error", "could not save enrollment token")
		return
	}
	if err := s.Ops.CreateDeployment(r.Context(), job); err != nil {
		credential.Clear()
		writeError(w, http.StatusInternalServerError, "internal_error", "could not save deployment")
		return
	}
	if err := s.writeAudit(r.Context(), username, "deployment.create", job.ID, "allowed", map[string]any{
		"host": job.Host, "port": job.Port, "username": job.Username,
		"save_credential":   request.SaveCredential || job.SavedCredentialID != "",
		"credential_reused": credentialReused, "credential_source_host": credentialSourceHost,
	}); err != nil {
		credential.Clear()
		job.Status, job.Phase, job.Error = "failed", "failed", "deployment audit could not be recorded"
		_ = s.Ops.UpdateDeployment(context.Background(), job)
		writeError(w, http.StatusInternalServerError, "audit_unavailable", "deployment was not started because its audit record could not be saved")
		return
	}
	go s.runDeployment(job, credential, rawToken, username)
	writeJSON(w, http.StatusAccepted, job)
}

func (s *server) runDeployment(job store.DeploymentJob, credential delivery.Credential, enrollmentToken, username string) {
	defer credential.Clear()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	start := s.Now()
	job.Status, job.Phase, job.StartedAt = "running", "connecting", &start
	_ = s.Ops.UpdateDeployment(ctx, job)
	deviceID, err := s.Deployer.Deploy(ctx, job, credential, enrollmentToken)
	finish := s.Now()
	job.FinishedAt = &finish
	if err != nil {
		job.Status, job.Phase, job.Error = "failed", "failed", safeDeploymentError(err)
		_ = s.Ops.UpdateDeployment(context.Background(), job)
		s.audit(context.Background(), username, "deployment.finish", job.ID, "failed", map[string]any{"host": job.Host, "error": job.Error})
		return
	}
	job.Status, job.Phase, job.DeviceID, job.Error = "succeeded", "complete", deviceID, ""
	_ = s.Ops.UpdateDeployment(context.Background(), job)
	if job.SavedCredentialID != "" {
		_ = s.Ops.MarkCredentialUsed(context.Background(), job.SavedCredentialID, finish)
		s.audit(context.Background(), username, "credential.use", job.SavedCredentialID, "allowed", map[string]any{"deployment_id": job.ID})
	}
	s.audit(context.Background(), username, "deployment.finish", job.ID, "allowed", map[string]any{"host": job.Host, "device_id": deviceID})
}

func safeDeploymentError(err error) string {
	message := strings.TrimSpace(err.Error())
	if len(message) > 240 {
		message = message[:240]
	}
	if message == "" {
		return "deployment failed"
	}
	return message
}

func (s *server) listDeployments(w http.ResponseWriter, r *http.Request, _ string) {
	if s.Ops == nil {
		writeError(w, http.StatusServiceUnavailable, "deployment_unavailable", "agent deployment is not configured")
		return
	}
	items, err := s.Ops.ListDeployments(r.Context(), queryLimit(r, 50, 200))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list deployments")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deployments": items})
}

func (s *server) getDeployment(w http.ResponseWriter, r *http.Request, _ string) {
	if s.Ops == nil {
		writeError(w, http.StatusServiceUnavailable, "deployment_unavailable", "agent deployment is not configured")
		return
	}
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "invalid_deployment_id", "deployment id must be a UUID")
		return
	}
	job, err := s.Ops.GetDeployment(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "deployment not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load deployment")
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func queryLimit(r *http.Request, fallback, maximum int) int {
	raw := strings.TrimSpace(r.URL.Query().Get("limit"))
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed < 1 || parsed > maximum {
		return fallback
	}
	return parsed
}

func validateCredentialMaterial(authType, password, privateKey, passphrase, sudoMode, sudoPassword string) (secret, sudo []byte, err error) {
	authType = strings.ToLower(strings.TrimSpace(authType))
	switch authType {
	case "password":
		if password == "" {
			return nil, nil, errors.New("password is required for password authentication")
		}
		secret = []byte(password)
	case "private_key":
		if strings.TrimSpace(privateKey) == "" {
			return nil, nil, errors.New("private_key is required for private key authentication")
		}
		secret = []byte(privateKey)
		if passphrase != "" {
			secret = append(secret, 0)
			secret = append(secret, []byte(passphrase)...)
		}
	default:
		return nil, nil, errors.New("auth_type must be password or private_key")
	}
	switch sudoMode {
	case "same_password":
		if authType != "password" {
			zeroBytes(secret)
			return nil, nil, errors.New("same_password sudo mode requires password authentication")
		}
	case "sudo_password":
		if sudoPassword == "" {
			zeroBytes(secret)
			return nil, nil, errors.New("sudo_password is required")
		}
		sudo = []byte(sudoPassword)
	case "nopasswd":
	default:
		zeroBytes(secret)
		return nil, nil, errors.New("sudo_mode must be nopasswd, same_password, or sudo_password")
	}
	return secret, sudo, nil
}

func zeroBytes(data []byte) {
	for i := range data {
		data[i] = 0
	}
}

func zeroStringBytes(values ...[]byte) {
	for _, value := range values {
		zeroBytes(value)
	}
}

func (s *server) auditDeploymentError(ctx context.Context, actor, action, target string, err error) {
	_ = ctx
	s.audit(context.Background(), actor, action, target, "failed", map[string]any{"error": safeDeploymentError(err)})
}
