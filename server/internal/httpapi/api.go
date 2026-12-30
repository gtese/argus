package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/archive"
	"github.com/gtese/argus/server/internal/auth"
	"github.com/gtese/argus/server/internal/delivery"
	"github.com/gtese/argus/server/internal/discovery"
	"github.com/gtese/argus/server/internal/fingerprint"
	"github.com/gtese/argus/server/internal/ipintel"
	argusoidc "github.com/gtese/argus/server/internal/oidc"
	"github.com/gtese/argus/server/internal/pki"
	"github.com/gtese/argus/server/internal/store"
	"github.com/gtese/argus/server/internal/vault"
	"github.com/jackc/pgx/v5/pgconn"
)

type Service struct {
	Store             store.Store
	Sessions          *auth.SessionCodec
	Issuer            *pki.Issuer
	Now               func() time.Time
	EnrollmentTTL     time.Duration
	OfflineAfter      time.Duration
	AllowedOrigin     string
	OIDC              *argusoidc.Manager
	Fingerprints      *fingerprint.Verifier
	FingerprintKeyIDs map[string]struct{}
	IPIntel           *ipintel.Resolver
	Archive           *archive.Manager
	Ops               store.OpsStore
	Vault             *vault.Vault
	Scanner           *discovery.Scanner
	Release           *delivery.Package
	Deployer          delivery.Deployer
}

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var eventKindPattern = regexp.MustCompile(`^[a-z][a-z0-9_.]{1,63}$`)

type eventCursor struct {
	CollectedAt time.Time `json:"collected_at"`
	EventID     string    `json:"event_id"`
}

type server struct {
	*Service
	limiter     *loginLimiter
	oidcLimiter *windowLimiter
}

func NewAdminHandler(service Service) http.Handler {
	s := newServer(service)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", health)
	mux.HandleFunc("POST /api/v1/auth/login", s.login)
	mux.HandleFunc("GET /api/v1/auth/oidc/status", s.oidcStatus)
	mux.HandleFunc("GET /api/v1/auth/oidc/login", s.oidcLogin)
	mux.HandleFunc("GET /api/v1/auth/oidc/callback", s.oidcCallback)
	mux.HandleFunc("POST /api/v1/auth/logout", s.logout)
	mux.HandleFunc("GET /api/v1/me", s.requireSession(s.me))
	mux.HandleFunc("GET /api/v1/dashboard", s.requireSession(s.dashboard))
	mux.HandleFunc("GET /api/v1/posture/remote-transfers", s.requireSession(s.remoteTransfers))
	mux.HandleFunc("GET /api/v1/posture/remote-summary", s.requireSession(s.remoteTransferSummary))
	mux.HandleFunc("GET /api/v1/devices", s.requireSession(s.listDevices))
	mux.HandleFunc("GET /api/v1/accounts", s.requireSession(s.listAccounts))
	mux.HandleFunc("GET /api/v1/events", s.requireSession(s.listEvents))
	mux.HandleFunc("GET /api/v1/gateway/summaries", s.requireSession(s.listGatewaySummaries))
	mux.HandleFunc("GET /api/v1/gateway/coverage", s.requireSession(s.gatewayCoverage))
	mux.HandleFunc("POST /api/v1/enrollment-tokens", s.requireSession(s.createEnrollmentToken))
	mux.HandleFunc("GET /api/v1/whitelist", s.requireSession(s.listWhitelist))
	mux.HandleFunc("POST /api/v1/whitelist", s.requireSession(s.createWhitelistRule))
	mux.HandleFunc("DELETE /api/v1/whitelist/{id}", s.requireSession(s.deleteWhitelistRule))
	mux.HandleFunc("GET /api/v1/process-whitelist", s.requireSession(s.listProcessWhitelist))
	mux.HandleFunc("POST /api/v1/process-whitelist", s.requireSession(s.createProcessWhitelistEntry))
	mux.HandleFunc("DELETE /api/v1/process-whitelist/{id}", s.requireSession(s.deleteProcessWhitelistEntry))
	mux.HandleFunc("GET /api/v1/user-whitelist", s.requireSession(s.listUserWhitelist))
	mux.HandleFunc("POST /api/v1/user-whitelist", s.requireSession(s.createUserWhitelistEntry))
	mux.HandleFunc("DELETE /api/v1/user-whitelist/{id}", s.requireSession(s.deleteUserWhitelistEntry))
	mux.HandleFunc("GET /api/v1/alerts", s.requireSession(s.listAlerts))
	mux.HandleFunc("GET /api/v1/alerts/stream", s.requireSession(s.alertStream))
	mux.HandleFunc("POST /api/v1/alerts/{id}/ack", s.requireSession(s.acknowledgeAlert))
	mux.HandleFunc("POST /api/v1/alerts/{id}/close", s.requireSession(s.closeAlert))
	mux.HandleFunc("GET /api/v1/fingerprints", s.requireSession(s.listFingerprintBundles))
	mux.HandleFunc("POST /api/v1/fingerprints/import", s.requireSession(s.importFingerprintBundle))
	mux.HandleFunc("GET /api/v1/archive/status", s.requireSession(s.archiveStatus))
	mux.HandleFunc("GET /api/v1/archive/segments", s.requireSession(s.listArchiveSegments))
	mux.HandleFunc("POST /api/v1/archive/run", s.requireSession(s.runArchive))
	mux.HandleFunc("POST /api/v1/archive/{id}/verify", s.requireSession(s.verifyArchiveSegment))
	mux.HandleFunc("GET /api/v1/scan/scopes", s.requireSession(s.scanScopes))
	mux.HandleFunc("POST /api/v1/scan/runs", s.requireSession(s.createScanRun))
	mux.HandleFunc("GET /api/v1/scan/runs", s.requireSession(s.listScanRuns))
	mux.HandleFunc("GET /api/v1/scan/runs/{id}", s.requireSession(s.getScanRun))
	mux.HandleFunc("GET /api/v1/scan/hosts", s.requireSession(s.listScanHosts))
	mux.HandleFunc("GET /api/v1/credentials", s.requireSession(s.listCredentials))
	mux.HandleFunc("DELETE /api/v1/credentials/{id}", s.requireSession(s.deleteCredential))
	mux.HandleFunc("POST /api/v1/credentials/{id}/rotate", s.requireSession(s.rotateCredential))
	mux.HandleFunc("POST /api/v1/credentials/{id}/reuse", s.requireSession(s.setCredentialReuse))
	mux.HandleFunc("POST /api/v1/deployments", s.requireSession(s.createDeployment))
	mux.HandleFunc("GET /api/v1/deployments", s.requireSession(s.listDeployments))
	mux.HandleFunc("GET /api/v1/deployments/{id}", s.requireSession(s.getDeployment))
	mux.HandleFunc("GET /api/v1/releases/status", s.requireSession(s.releaseStatus))
	return securityHeaders(s.originGuard(mux))
}

func NewAgentHandler(service Service) http.Handler {
	s := newServer(service)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", health)
	mux.HandleFunc("POST /agent/v1/enroll", s.enroll)
	mux.HandleFunc("POST /agent/v1/renew", s.renewDevice)
	mux.HandleFunc("POST /agent/v1/events", s.ingest)
	mux.HandleFunc("POST /gateway/v1/summaries", s.ingestGatewayBatch)
	mux.HandleFunc("POST /gateway/v1/heartbeat", s.gatewayHeartbeat)
	mux.HandleFunc("GET /agent/v1/fingerprints/current", s.currentFingerprintBundle)
	mux.HandleFunc("GET /agent/v1/releases/current", s.currentAgentRelease)
	mux.HandleFunc("GET /agent/v1/releases/{version}/artifacts/{name}", s.agentReleaseArtifact)
	return securityHeaders(mux)
}

func newServer(service Service) *server {
	if service.Now == nil {
		service.Now = time.Now
	}
	if service.EnrollmentTTL <= 0 {
		service.EnrollmentTTL = 15 * time.Minute
	}
	if service.OfflineAfter <= 0 {
		service.OfflineAfter = 15 * time.Minute
	}
	if strings.TrimSpace(service.AllowedOrigin) == "" {
		service.AllowedOrigin = "https://sec.tri.local"
	}
	return &server{Service: &service, limiter: newLoginLimiter(), oidcLimiter: newWindowLimiter(30, time.Minute)}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *server) originGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("Origin") != s.AllowedOrigin {
			writeError(w, http.StatusForbidden, "origin_denied", "request origin is not allowed")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func health(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok","service":"argus-server","schema_version":"` + v1.SchemaVersion + `"}`))
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	key := clientKey(r)
	if !s.limiter.allow(key, s.Now()) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many login attempts")
		return
	}
	var request struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readJSON(w, r, 16<<10, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	admin, err := s.Store.GetLocalAdmin(r.Context(), strings.TrimSpace(request.Username))
	storedHash := auth.DummyPasswordHash
	if err == nil {
		storedHash = admin.PasswordHash
	}
	passwordOK := auth.VerifyPassword(storedHash, request.Password)
	if err != nil || !passwordOK {
		s.limiter.fail(key, s.Now())
		s.audit(r.Context(), request.Username, "auth.login", "", "denied", nil)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}
	s.limiter.succeed(key)
	if !s.issueSession(w, r, admin.Username, "local", "") {
		return
	}
	s.audit(r.Context(), admin.Username, "auth.login", "", "allowed", map[string]any{"method": "local"})
	writeJSON(w, http.StatusOK, map[string]any{"username": admin.Username})
}

func (s *server) issueSession(w http.ResponseWriter, r *http.Request, username, method, subject string) bool {
	now := s.Now()
	issued, err := s.Sessions.Issue(now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not create session")
		return false
	}
	if err := s.Store.CreateSession(r.Context(), store.Session{
		TokenHash: issued.TokenHash, Username: username, AuthMethod: method,
		Subject: subject, ExpiresAt: issued.ExpiresAt,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not save session")
		return false
	}
	http.SetCookie(w, &http.Cookie{
		Name: auth.CookieName, Value: issued.CookieToken, Path: "/", HttpOnly: true,
		Secure: true, SameSite: http.SameSiteLaxMode, Expires: issued.ExpiresAt,
		MaxAge: int(issued.ExpiresAt.Sub(now).Seconds()),
	})
	return true
}

const oidcStateCookie = "argus_oidc_state"

func (s *server) oidcStatus(w http.ResponseWriter, _ *http.Request) {
	enabled := s.OIDC != nil && s.OIDC.Enabled()
	loginURL := ""
	if enabled {
		loginURL = s.OIDC.LoginURL()
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": enabled, "login_url": loginURL})
}

func (s *server) oidcLogin(w http.ResponseWriter, r *http.Request) {
	if s.OIDC == nil || !s.OIDC.Enabled() {
		writeError(w, http.StatusNotFound, "oidc_disabled", "OIDC login is not enabled")
		return
	}
	key := clientKey(r)
	if !s.oidcLimiter.allow(key, s.Now()) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many OIDC login requests")
		return
	}
	start, err := s.OIDC.BeginFor(r.Context(), key)
	if err != nil {
		if errors.Is(err, argusoidc.ErrTooManyFlows) {
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many pending OIDC login requests")
			return
		}
		writeError(w, http.StatusBadGateway, "oidc_unavailable", "identity provider is unavailable")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: oidcStateCookie, Value: start.State, Path: "/api/v1/auth/oidc/", HttpOnly: true,
		Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 600,
	})
	http.Redirect(w, r, start.AuthorizationURL, http.StatusFound)
}

func (s *server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	clearStateCookie := func() {
		http.SetCookie(w, &http.Cookie{
			Name: oidcStateCookie, Value: "", Path: "/api/v1/auth/oidc/", HttpOnly: true,
			Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: -1,
		})
	}
	if s.OIDC == nil || !s.OIDC.Enabled() {
		clearStateCookie()
		writeError(w, http.StatusNotFound, "oidc_disabled", "OIDC login is not enabled")
		return
	}
	state := r.URL.Query().Get("state")
	stateCookie, err := r.Cookie(oidcStateCookie)
	if err != nil || state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(stateCookie.Value)) != 1 {
		clearStateCookie()
		s.audit(r.Context(), "oidc", "auth.login", "", "denied", map[string]any{"reason": "state"})
		writeError(w, http.StatusBadRequest, "invalid_state", "OIDC state is invalid or expired")
		return
	}
	clearStateCookie()
	if providerError := r.URL.Query().Get("error"); providerError != "" {
		s.OIDC.Cancel(state)
		s.audit(r.Context(), "oidc", "auth.login", "", "denied", map[string]any{"reason": "provider_error"})
		writeError(w, http.StatusUnauthorized, "oidc_denied", "identity provider rejected login")
		return
	}
	identity, err := s.OIDC.Complete(r.Context(), state, r.URL.Query().Get("code"))
	if err != nil {
		status, code, message := http.StatusBadGateway, "oidc_unavailable", "identity provider request failed"
		switch {
		case errors.Is(err, argusoidc.ErrInvalidState), errors.Is(err, argusoidc.ErrInvalidToken):
			status, code, message = http.StatusBadRequest, "invalid_oidc_response", "OIDC response is invalid"
		case errors.Is(err, argusoidc.ErrForbidden):
			status, code, message = http.StatusForbidden, "forbidden", "account lacks the sec:admin role"
		}
		s.audit(r.Context(), "oidc", "auth.login", "", "denied", map[string]any{"reason": code})
		writeError(w, status, code, message)
		return
	}
	if !s.issueSession(w, r, identity.Username, "oidc", identity.Subject) {
		return
	}
	s.audit(r.Context(), identity.Username, "auth.login", "", "allowed", map[string]any{"method": "oidc", "subject": identity.Subject})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(auth.CookieName); err == nil {
		if tokenHash, err := s.Sessions.Parse(cookie.Value); err == nil {
			_ = s.Store.DeleteSession(r.Context(), tokenHash)
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name: auth.CookieName, Value: "", Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode, MaxAge: -1,
	})
	w.WriteHeader(http.StatusNoContent)
}

type contextKey string

const (
	usernameKey   contextKey = "username"
	authMethodKey contextKey = "auth_method"
	subjectKey    contextKey = "auth_subject"
)

func (s *server) requireSession(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(auth.CookieName)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		tokenHash, err := s.Sessions.Parse(cookie.Value)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		session, err := s.Store.GetSession(r.Context(), tokenHash)
		if err != nil || !session.ExpiresAt.After(s.Now()) {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		ctx := context.WithValue(r.Context(), usernameKey, session.Username)
		ctx = context.WithValue(ctx, authMethodKey, session.AuthMethod)
		ctx = context.WithValue(ctx, subjectKey, session.Subject)
		next(w, r.WithContext(ctx), session.Username)
	}
}

func (s *server) me(w http.ResponseWriter, _ *http.Request, username string) {
	writeJSON(w, http.StatusOK, map[string]any{"username": username})
}

func (s *server) createEnrollmentToken(w http.ResponseWriter, r *http.Request, username string) {
	var request struct {
		Label string `json:"label"`
		Role  string `json:"role"`
	}
	request.Label = ""
	if r.Body != nil {
		if err := readOptionalJSON(w, r, 16<<10, &request); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
			return
		}
	}
	role, ok := store.NormalizeDeviceRole(strings.TrimSpace(request.Role))
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_role", "role must be agent or gateway")
		return
	}
	raw, hash, err := randomToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not create token")
		return
	}
	expires := s.Now().Add(s.EnrollmentTTL)
	if err := s.Store.CreateEnrollmentToken(r.Context(), store.EnrollmentToken{
		TokenHash: hash, Label: strings.TrimSpace(request.Label), Role: role, CreatedBy: username,
		ExpiresAt: expires,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not save token")
		return
	}
	installHint := "argus-agent enroll --server https://sec.tri.local --state-dir /var/lib/argus-agent --token <TOKEN>"
	if role == store.DeviceRoleGateway {
		installHint = "sudo -u argus-gateway argus-gateway-relay enroll --server https://sec.tri.local --state-dir /var/lib/argus-gateway-relay --token-file /run/argus-gateway-enroll.token"
	}
	s.audit(r.Context(), username, "enrollment_token.create", request.Label, "allowed", map[string]any{"role": role})
	writeJSON(w, http.StatusCreated, map[string]any{
		"token": raw, "expires_at": expires.UTC(), "role": role, "install_hint": installHint,
	})
}

func (s *server) listWhitelist(w http.ResponseWriter, r *http.Request, _ string) {
	rules, err := s.Store.ListDestinationRules(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list destination rules")
		return
	}
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].CreatedAt.Equal(rules[j].CreatedAt) {
			return rules[i].ID < rules[j].ID
		}
		return rules[i].CreatedAt.Before(rules[j].CreatedAt)
	})
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *server) createWhitelistRule(w http.ResponseWriter, r *http.Request, username string) {
	var request struct {
		Type   string `json:"type"`
		Value  string `json:"value"`
		Label  string `json:"label"`
		Reason string `json:"reason"`
	}
	if err := readJSON(w, r, 16<<10, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	request.Type = strings.ToLower(strings.TrimSpace(request.Type))
	request.Label = strings.TrimSpace(request.Label)
	request.Reason = strings.TrimSpace(request.Reason)
	if request.Reason == "" || len(request.Reason) > 500 || len(request.Label) > 200 {
		writeError(w, http.StatusBadRequest, "invalid_request", "reason is required and fields must be bounded")
		return
	}
	value, err := store.NormalizeRule(request.Type, request.Value)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_rule", err.Error())
		return
	}
	rule, err := s.Store.CreateDestinationRule(r.Context(), store.DestinationRule{
		RuleType: request.Type, Value: value, Label: request.Label, Reason: request.Reason,
		CreatedBy: username, CreatedAt: s.Now(),
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "duplicate_rule", "destination rule already exists")
		} else {
			writeError(w, http.StatusInternalServerError, "internal_error", "could not save destination rule")
		}
		return
	}
	s.audit(r.Context(), username, "whitelist.create", rule.ID, "allowed", map[string]any{
		"type": rule.RuleType, "value": rule.Value, "reason": rule.Reason,
	})
	writeJSON(w, http.StatusCreated, rule)
}

func (s *server) deleteWhitelistRule(w http.ResponseWriter, r *http.Request, username string) {
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "invalid_rule_id", "rule id must be a UUID")
		return
	}
	var request struct {
		Reason string `json:"reason"`
	}
	if err := readJSON(w, r, 16<<10, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	request.Reason = strings.TrimSpace(request.Reason)
	if request.Reason == "" || len(request.Reason) > 500 {
		writeError(w, http.StatusBadRequest, "invalid_request", "reason is required")
		return
	}
	rule, err := s.Store.DeleteDestinationRule(r.Context(), id, username, request.Reason, s.Now())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "destination rule not found")
		} else {
			writeError(w, http.StatusInternalServerError, "internal_error", "could not delete destination rule")
		}
		return
	}
	s.audit(r.Context(), username, "whitelist.delete", rule.ID, "allowed", map[string]any{
		"type": rule.RuleType, "value": rule.Value, "reason": request.Reason,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) listAlerts(w http.ResponseWriter, r *http.Request, _ string) {
	values := r.URL.Query()
	status := strings.ToLower(strings.TrimSpace(values.Get("status")))
	if status == "" {
		status = "all"
	}
	switch status {
	case "all", "open", "acknowledged", "closed":
	default:
		writeError(w, http.StatusBadRequest, "invalid_status", "status must be all, open, acknowledged, or closed")
		return
	}
	category := strings.ToLower(strings.TrimSpace(values.Get("category")))
	if category == "" {
		category = "all"
	}
	if category != "all" && !store.IsAlertCategory(category) {
		writeError(w, http.StatusBadRequest, "invalid_category", "unsupported alert category")
		return
	}
	severity := strings.ToLower(strings.TrimSpace(values.Get("severity")))
	if severity == "" {
		severity = "all"
	}
	if severity != "all" && !store.IsAlertSeverity(severity) {
		writeError(w, http.StatusBadRequest, "invalid_severity", "unsupported alert severity")
		return
	}
	deviceID := strings.TrimSpace(values.Get("device_id"))
	if deviceID != "" && !uuidPattern.MatchString(deviceID) {
		writeError(w, http.StatusBadRequest, "invalid_device_id", "device_id must be a UUID")
		return
	}
	parseBound := func(name string) (*time.Time, bool) {
		raw := strings.TrimSpace(values.Get(name))
		if raw == "" {
			return nil, true
		}
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_time", name+" must be RFC3339")
			return nil, false
		}
		return &parsed, true
	}
	from, ok := parseBound("from")
	if !ok {
		return
	}
	to, ok := parseBound("to")
	if !ok {
		return
	}
	if from != nil && to != nil && from.After(*to) {
		writeError(w, http.StatusBadRequest, "invalid_time_range", "from must not be after to")
		return
	}
	search := strings.TrimSpace(values.Get("q"))
	if len(search) > 200 {
		writeError(w, http.StatusBadRequest, "invalid_search", "q must be at most 200 bytes")
		return
	}
	cursor := strings.TrimSpace(values.Get("cursor"))
	if len(cursor) > 2048 {
		writeError(w, http.StatusBadRequest, "invalid_cursor", "invalid alert cursor")
		return
	}
	if _, err := store.DecodeAlertCursor(cursor); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_cursor", "invalid alert cursor")
		return
	}
	limit := 100
	if raw := values.Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 500 {
			writeError(w, http.StatusBadRequest, "invalid_limit", "limit must be 1-500")
			return
		}
		limit = parsed
	}
	page, err := s.Store.ListAlertsPage(r.Context(), store.AlertQuery{
		Status: status, Category: category, Severity: severity, DeviceID: deviceID,
		From: from, To: to, Search: search, Limit: limit, Cursor: cursor,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list alerts")
		return
	}
	s.enrichAlertAccounts(r.Context(), page.Alerts)
	s.enrichAlertIPs(r.Context(), page.Alerts)
	if devices, deviceErr := s.Store.ListDevices(r.Context()); deviceErr == nil {
		names := make(map[string]string, len(devices))
		for _, device := range devices {
			names[device.ID] = device.Hostname
		}
		for index := range page.Facets.Devices {
			page.Facets.Devices[index].Hostname = names[page.Facets.Devices[index].DeviceID]
		}
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *server) acknowledgeAlert(w http.ResponseWriter, r *http.Request, username string) {
	s.transitionAlert(w, r, username, "acknowledged")
}

func (s *server) closeAlert(w http.ResponseWriter, r *http.Request, username string) {
	s.transitionAlert(w, r, username, "closed")
}

func (s *server) transitionAlert(w http.ResponseWriter, r *http.Request, username, target string) {
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "invalid_alert_id", "alert id must be a UUID")
		return
	}
	var request struct {
		Reason string `json:"reason"`
	}
	if err := readOptionalJSON(w, r, 16<<10, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	request.Reason = strings.TrimSpace(request.Reason)
	if len(request.Reason) > 500 {
		writeError(w, http.StatusBadRequest, "invalid_request", "reason is too long")
		return
	}
	var alert store.Alert
	var err error
	if target == "acknowledged" {
		alert, err = s.Store.AcknowledgeAlert(r.Context(), id, username, request.Reason, s.Now())
	} else {
		alert, err = s.Store.CloseAlert(r.Context(), id, username, request.Reason, s.Now())
	}
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "alert not found")
		case errors.Is(err, store.ErrInvalidTransition):
			writeError(w, http.StatusConflict, "invalid_transition", "alert cannot transition to that state")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "could not update alert")
		}
		return
	}
	action := "alert.ack"
	if target == "closed" {
		action = "alert.close"
	}
	s.audit(r.Context(), username, action, id, "allowed", map[string]any{"reason": request.Reason})
	writeJSON(w, http.StatusOK, alert)
}

func (s *server) listDevices(w http.ResponseWriter, r *http.Request, username string) {
	devices, err := s.Store.ListDevices(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list devices")
		return
	}
	out := make([]deviceView, 0, len(devices))
	for _, device := range devices {
		if device.Role == store.DeviceRoleGateway {
			continue
		}
		out = append(out, s.deviceView(device))
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": out})
}

type deviceView struct {
	store.Device
	Online bool `json:"online"`
}

func (s *server) deviceView(device store.Device) deviceView {
	online := device.LastSeenAt != nil && s.Now().Sub(*device.LastSeenAt) <= s.OfflineAfter
	return deviceView{Device: device, Online: online}
}

func (s *server) dashboard(w http.ResponseWriter, r *http.Request, username string) {
	devices, err := s.Store.ListDevices(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load dashboard")
		return
	}
	events, _, err := s.Store.ListEventsPage(r.Context(), store.EventQuery{Limit: 100, Scope: "security"})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load dashboard")
		return
	}
	deviceViews := make([]deviceView, 0, len(devices))
	online := 0
	for _, device := range devices {
		if device.Role == store.DeviceRoleGateway {
			continue
		}
		view := s.deviceView(device)
		if view.Online {
			online++
		}
		deviceViews = append(deviceViews, view)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"managed_devices": len(devices),
		"online_devices":  online,
		"devices":         deviceViews,
		"recent_events":   events,
		"generated_at":    s.Now().UTC(),
	})
}

func (s *server) listEvents(w http.ResponseWriter, r *http.Request, username string) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 500 {
			writeError(w, http.StatusBadRequest, "invalid_limit", "limit must be 1-500")
			return
		}
		limit = parsed
	}
	deviceID := strings.TrimSpace(r.URL.Query().Get("device_id"))
	if deviceID != "" && !uuidPattern.MatchString(deviceID) {
		writeError(w, http.StatusBadRequest, "invalid_device_id", "device_id must be a UUID")
		return
	}
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	if kind != "" && !eventKindPattern.MatchString(kind) {
		writeError(w, http.StatusBadRequest, "invalid_kind", "kind must be a valid event kind")
		return
	}
	scope := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("scope")))
	if scope == "" {
		scope = "security"
	}
	if scope != "security" && scope != "operations" && scope != "all" {
		writeError(w, http.StatusBadRequest, "invalid_scope", "scope must be security, operations, or all")
		return
	}
	query := store.EventQuery{DeviceID: deviceID, Kind: kind, Limit: limit, Scope: scope}
	if rawCursor := strings.TrimSpace(r.URL.Query().Get("cursor")); rawCursor != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(rawCursor)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_cursor", "cursor is invalid")
			return
		}
		var cursor eventCursor
		if err := json.Unmarshal(decoded, &cursor); err != nil ||
			cursor.CollectedAt.IsZero() ||
			!uuidPattern.MatchString(cursor.EventID) {
			writeError(w, http.StatusBadRequest, "invalid_cursor", "cursor is invalid")
			return
		}
		query.BeforeAt = cursor.CollectedAt
		query.BeforeID = cursor.EventID
	}
	events, hasMore, err := s.Store.ListEventsPage(r.Context(), query)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list events")
		return
	}
	nextCursor := ""
	if hasMore && len(events) > 0 {
		last := events[len(events)-1].Event
		payload, err := json.Marshal(eventCursor{CollectedAt: last.CollectedAt.UTC(), EventID: last.ID})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "could not encode event cursor")
			return
		}
		nextCursor = base64.RawURLEncoding.EncodeToString(payload)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events": events, "has_more": hasMore, "next_cursor": nextCursor,
	})
}

func (s *server) renewDevice(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Argus-Client-Verify") != "SUCCESS" {
		writeError(w, http.StatusUnauthorized, "mtls_required", "verified client certificate required")
		return
	}
	deviceID := normalizeCN(r.Header.Get("X-Argus-Client-CN"))
	if !uuidPattern.MatchString(deviceID) {
		writeError(w, http.StatusUnauthorized, "mtls_required", "client identity missing")
		return
	}
	var request struct {
		CSRPEM string `json:"csr_pem"`
	}
	if err := readJSON(w, r, 256<<10, &request); err != nil || strings.TrimSpace(request.CSRPEM) == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid renewal request")
		return
	}
	device, err := s.Store.GetDevice(r.Context(), deviceID)
	if err != nil {
		s.audit(r.Context(), "device:"+deviceID, "device.renew", deviceID, "denied", map[string]any{"reason": "unknown_device"})
		writeError(w, http.StatusUnauthorized, "unknown_device", "device is not enrolled")
		return
	}
	certFingerprint, err := clientCertificateFingerprint(r)
	if err != nil || certFingerprint != "" && !strings.EqualFold(certFingerprint, device.CertificateFingerprint) {
		s.audit(r.Context(), "device:"+deviceID, "device.renew", deviceID, "denied", map[string]any{"reason": "certificate_mismatch"})
		writeError(w, http.StatusForbidden, "certificate_mismatch", "client certificate does not match enrolled device")
		return
	}
	publicKeyPEM, err := s.Issuer.PublicKeyFromCSR([]byte(request.CSRPEM))
	if err != nil {
		s.audit(r.Context(), "device:"+deviceID, "device.renew", deviceID, "denied", map[string]any{"reason": "invalid_csr"})
		writeError(w, http.StatusBadRequest, "invalid_csr", "invalid certificate request")
		return
	}
	certPEM, fingerprint, err := s.Issuer.SignDeviceCSR([]byte(request.CSRPEM), deviceID, s.Now())
	if err != nil {
		s.audit(r.Context(), "device:"+deviceID, "device.renew", deviceID, "denied", map[string]any{"reason": "sign_failed"})
		writeError(w, http.StatusBadRequest, "invalid_csr", "could not issue certificate")
		return
	}
	if _, err := s.Store.RenewDeviceCertificate(r.Context(), deviceID, publicKeyPEM, fingerprint, s.Now()); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "unknown_device", "device is not enrolled")
		} else {
			writeError(w, http.StatusInternalServerError, "internal_error", "could not update device certificate")
		}
		return
	}
	s.audit(r.Context(), "device:"+deviceID, "device.renew", deviceID, "allowed", map[string]any{
		"certificate_fingerprint": fingerprint,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"device_id": deviceID, "role": device.Role, "certificate_pem": string(certPEM),
		"ca_certificate_pem": string(s.Issuer.CAPEM()),
	})
}

func (s *server) enroll(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Token        string `json:"token"`
		CSRPEM       string `json:"csr_pem"`
		Hostname     string `json:"hostname"`
		IP           string `json:"ip"`
		AgentVersion string `json:"agent_version"`
	}
	if err := readJSON(w, r, 256<<10, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	if request.Token == "" || request.Hostname == "" || request.AgentVersion == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "missing required field")
		return
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(request.IP))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid ip")
		return
	}
	if len(request.Hostname) > 255 || strings.ContainsAny(request.Hostname, "\x00\r\n") {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid hostname")
		return
	}
	publicKeyPEM, err := s.Issuer.PublicKeyFromCSR([]byte(request.CSRPEM))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_csr", "invalid certificate request")
		return
	}
	deviceID, err := randomUUID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not allocate device id")
		return
	}
	now := s.Now()
	certPEM, fingerprint, err := s.Issuer.SignDeviceCSR([]byte(request.CSRPEM), deviceID, now)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_csr", "could not issue certificate")
		return
	}
	tokenHash := sha256Hex(request.Token)
	enrolledDevice, err := s.Store.EnrollDevice(r.Context(), tokenHash, store.Device{
		ID: deviceID, Hostname: request.Hostname, IP: addr.String(), AgentVersion: request.AgentVersion,
		PublicKeyPEM: publicKeyPEM, CertificateFingerprint: fingerprint, EnrolledAt: now,
	}, now)
	if err != nil {
		if errors.Is(err, store.ErrTokenUnavailable) {
			writeError(w, http.StatusUnauthorized, "invalid_token", "enrollment token is invalid, used, or expired")
		} else {
			writeError(w, http.StatusConflict, "enrollment_conflict", "could not enroll device")
		}
		return
	}
	s.audit(r.Context(), "device:"+deviceID, "device.enroll", request.Hostname, "allowed", nil)
	writeJSON(w, http.StatusCreated, map[string]any{
		"device_id": deviceID, "role": enrolledDevice.Role, "certificate_pem": string(certPEM),
		"ca_certificate_pem": string(s.Issuer.CAPEM()),
	})
}

func (s *server) ingest(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Argus-Client-Verify") != "SUCCESS" {
		writeError(w, http.StatusUnauthorized, "mtls_required", "verified client certificate required")
		return
	}
	clientID := normalizeCN(r.Header.Get("X-Argus-Client-CN"))
	if clientID == "" {
		writeError(w, http.StatusUnauthorized, "mtls_required", "client identity missing")
		return
	}
	var batch v1.Batch
	if err := readJSON(w, r, 8<<20, &batch); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid event batch")
		return
	}
	if err := batch.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_batch", err.Error())
		return
	}
	for _, event := range batch.Events {
		if event.ReceivedAt != nil {
			writeError(w, http.StatusBadRequest, "invalid_batch", "received_at is server-owned and must be omitted")
			return
		}
	}
	if clientID != batch.DeviceID {
		writeError(w, http.StatusForbidden, "identity_mismatch", "client certificate does not match device")
		return
	}
	device, err := s.Store.GetDevice(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unknown_device", "device is not enrolled")
		return
	}
	certFingerprint, err := clientCertificateFingerprint(r)
	if err != nil || certFingerprint != "" && !strings.EqualFold(certFingerprint, device.CertificateFingerprint) {
		writeError(w, http.StatusForbidden, "certificate_mismatch", "client certificate does not match enrolled device")
		return
	}
	if batchContainsUnredactedSecrets(batch) {
		writeError(w, http.StatusBadRequest, "unredacted_secret", "event batch contains unredacted secret arguments")
		return
	}
	expectedHash, err := v1.ChainHash(batch.PrevChainHash, batch.Events)
	if err != nil || expectedHash != batch.BatchHash {
		writeError(w, http.StatusBadRequest, "batch_hash_mismatch", "batch hash is invalid")
		return
	}
	if err := v1.VerifyBatchSignature(device.PublicKeyPEM, batch.BatchHash, batch.Signature); err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_signature", "batch signature is invalid")
		return
	}
	for _, event := range batch.Events {
		if err := store.ValidateContentMatch(event); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_content_evidence", "content evidence must contain only safe rule and digest metadata")
			return
		}
	}
	result, err := s.Store.AcceptBatch(r.Context(), clientID, batch, s.Now())
	if err != nil {
		if errors.Is(err, store.ErrInvalidEvidence) {
			writeError(w, http.StatusBadRequest, "invalid_content_evidence", "content evidence requires an external destination")
		} else if errors.Is(err, store.ErrChainMismatch) || errors.Is(err, store.ErrBatchConflict) {
			writeError(w, http.StatusConflict, "chain_conflict", "event chain continuity failed")
		} else {
			log.Printf("argus ingest failed device=%s batch=%s cause=%s",
				clientID, batch.BatchID, safeStoreError(err))
			writeError(w, http.StatusInternalServerError, "internal_error", "could not store event batch")
		}
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func safeStoreError(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return fmt.Sprintf("postgres_code=%s constraint=%s", pgErr.Code, pgErr.ConstraintName)
	}
	return fmt.Sprintf("type=%T", err)
}

func clientCertificateFingerprint(r *http.Request) (string, error) {
	encoded := strings.TrimSpace(r.Header.Get("X-Argus-Client-Cert"))
	if encoded == "" {
		return "", nil
	}
	decoded, err := url.PathUnescape(encoded)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode([]byte(decoded))
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errors.New("client certificate header is not PEM")
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), nil
}

func batchContainsUnredactedSecrets(batch v1.Batch) bool {
	for _, event := range batch.Events {
		if event.Process == nil {
			continue
		}
		redacted := v1.RedactArgs(event.Process.Args)
		if len(redacted) != len(event.Process.Args) {
			return true
		}
		for i := range redacted {
			if redacted[i] != event.Process.Args[i] {
				return true
			}
		}
	}
	return false
}

func normalizeCN(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	for _, part := range strings.Split(value, "/") {
		if strings.HasPrefix(part, "CN=") {
			return strings.TrimPrefix(part, "CN=")
		}
	}
	if strings.HasPrefix(value, "CN=") {
		return strings.TrimPrefix(value, "CN=")
	}
	return value
}

func randomToken(size int) (raw, hash string, err error) {
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	raw = base64.RawURLEncoding.EncodeToString(buf)
	return raw, sha256Hex(raw), nil
}

func sha256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func randomUUID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	buf[6] = (buf[6] & 0x0f) | 0x40
	buf[8] = (buf[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		buf[0:4], buf[4:6], buf[6:8], buf[8:10], buf[10:16]), nil
}

func (s *server) audit(ctx context.Context, actor, action, target, result string, details map[string]any) {
	_ = s.writeAudit(ctx, actor, action, target, result, details)
}

func (s *server) writeAudit(ctx context.Context, actor, action, target, result string, details map[string]any) error {
	merged := make(map[string]any, len(details)+2)
	for key, value := range details {
		merged[key] = value
	}
	if method, ok := ctx.Value(authMethodKey).(string); ok && method != "" {
		merged["auth_method"] = method
	}
	if subject, ok := ctx.Value(subjectKey).(string); ok && subject != "" {
		merged["auth_subject"] = subject
	}
	return s.Store.WriteAudit(ctx, store.AuditRecord{
		Actor: actor, Action: action, Target: target, Result: result,
		OccurredAt: s.Now(), Details: merged,
	})
}

func readJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("multiple JSON values")
	}
	return nil
}

func readOptionalJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(dst)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("multiple JSON values")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(value)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": message}})
}

func clientKey(r *http.Request) string {
	if value := strings.TrimSpace(r.Header.Get("X-Real-IP")); value != "" {
		return value
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

type loginLimiter struct {
	mu        sync.Mutex
	entries   map[string]loginAttempt
	nextPrune time.Time
}

type loginAttempt struct {
	failures     int
	blockedUntil time.Time
	lastSeen     time.Time
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{entries: make(map[string]loginAttempt)}
}

func (l *loginLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(now)
	return !l.entries[key].blockedUntil.After(now)
}

func (l *loginLimiter) fail(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry := l.entries[key]
	entry.lastSeen = now
	entry.failures++
	if entry.failures >= 5 {
		entry.blockedUntil = now.Add(5 * time.Minute)
		entry.failures = 0
	}
	l.entries[key] = entry
}

func (l *loginLimiter) pruneLocked(now time.Time) {
	if len(l.entries) < 2048 || (now.Before(l.nextPrune) && len(l.entries) <= 4096) {
		return
	}
	l.nextPrune = now.Add(time.Minute)
	for key, entry := range l.entries {
		if now.Sub(entry.lastSeen) > 15*time.Minute && !entry.blockedUntil.After(now) {
			delete(l.entries, key)
		}
	}
	if len(l.entries) <= 4096 {
		return
	}
	keys := make([]string, 0, len(l.entries))
	for key := range l.entries {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		return l.entries[keys[i]].lastSeen.Before(l.entries[keys[j]].lastSeen)
	})
	for _, key := range keys[:len(keys)-4096] {
		delete(l.entries, key)
	}
}

func (l *loginLimiter) succeed(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

type windowLimiter struct {
	mu        sync.Mutex
	limit     int
	window    time.Duration
	entries   map[string]windowEntry
	nextPrune time.Time
}

type windowEntry struct {
	start time.Time
	count int
}

func newWindowLimiter(limit int, window time.Duration) *windowLimiter {
	return &windowLimiter{limit: limit, window: window, entries: make(map[string]windowEntry)}
}

func (l *windowLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(now)
	entry := l.entries[key]
	if entry.start.IsZero() || now.Sub(entry.start) >= l.window {
		entry = windowEntry{start: now}
	}
	if entry.count >= l.limit {
		return false
	}
	entry.count++
	l.entries[key] = entry
	return true
}

func (l *windowLimiter) pruneLocked(now time.Time) {
	if len(l.entries) < 2048 || (now.Before(l.nextPrune) && len(l.entries) <= 4096) {
		return
	}
	l.nextPrune = now.Add(time.Minute)
	for key, entry := range l.entries {
		if now.Sub(entry.start) >= l.window {
			delete(l.entries, key)
		}
	}
	if len(l.entries) <= 4096 {
		return
	}
	keys := make([]string, 0, len(l.entries))
	for key := range l.entries {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		return l.entries[keys[i]].start.Before(l.entries[keys[j]].start)
	})
	for _, key := range keys[:len(keys)-4096] {
		delete(l.entries, key)
	}
}
