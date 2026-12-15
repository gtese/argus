package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/auth"
	"github.com/gtese/argus/server/internal/pki"
	"github.com/gtese/argus/server/internal/store"
)

type Service struct {
	Store         store.Store
	Sessions      *auth.SessionCodec
	Issuer        *pki.Issuer
	Now           func() time.Time
	EnrollmentTTL time.Duration
	OfflineAfter  time.Duration
	AllowedOrigin string
}

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type server struct {
	*Service
	limiter *loginLimiter
}

func NewAdminHandler(service Service) http.Handler {
	s := newServer(service)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", health)
	mux.HandleFunc("POST /api/v1/auth/login", s.login)
	mux.HandleFunc("POST /api/v1/auth/logout", s.logout)
	mux.HandleFunc("GET /api/v1/me", s.requireSession(s.me))
	mux.HandleFunc("GET /api/v1/dashboard", s.requireSession(s.dashboard))
	mux.HandleFunc("GET /api/v1/devices", s.requireSession(s.listDevices))
	mux.HandleFunc("GET /api/v1/events", s.requireSession(s.listEvents))
	mux.HandleFunc("POST /api/v1/enrollment-tokens", s.requireSession(s.createEnrollmentToken))
	return securityHeaders(s.originGuard(mux))
}

func NewAgentHandler(service Service) http.Handler {
	s := newServer(service)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", health)
	mux.HandleFunc("POST /agent/v1/enroll", s.enroll)
	mux.HandleFunc("POST /agent/v1/events", s.ingest)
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
	return &server{Service: &service, limiter: newLoginLimiter()}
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
	if err != nil || !auth.VerifyPassword(admin.PasswordHash, request.Password) {
		s.limiter.fail(key, s.Now())
		s.audit(r.Context(), request.Username, "auth.login", "", "denied", nil)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}
	s.limiter.succeed(key)
	issued, err := s.Sessions.Issue(s.Now())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not create session")
		return
	}
	if err := s.Store.CreateSession(r.Context(), store.Session{
		TokenHash: issued.TokenHash, Username: admin.Username, ExpiresAt: issued.ExpiresAt,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not save session")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: auth.CookieName, Value: issued.CookieToken, Path: "/", HttpOnly: true,
		Secure: true, SameSite: http.SameSiteLaxMode, Expires: issued.ExpiresAt,
		MaxAge: int(time.Until(issued.ExpiresAt).Seconds()),
	})
	s.audit(r.Context(), admin.Username, "auth.login", "", "allowed", nil)
	writeJSON(w, http.StatusOK, map[string]any{"username": admin.Username})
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

const usernameKey contextKey = "username"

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
		next(w, r.WithContext(context.WithValue(r.Context(), usernameKey, session.Username)), session.Username)
	}
}

func (s *server) me(w http.ResponseWriter, _ *http.Request, username string) {
	writeJSON(w, http.StatusOK, map[string]any{"username": username})
}

func (s *server) createEnrollmentToken(w http.ResponseWriter, r *http.Request, username string) {
	var request struct {
		Label string `json:"label"`
	}
	request.Label = ""
	if r.Body != nil {
		if err := readOptionalJSON(w, r, 16<<10, &request); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
			return
		}
	}
	raw, hash, err := randomToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not create token")
		return
	}
	expires := s.Now().Add(s.EnrollmentTTL)
	if err := s.Store.CreateEnrollmentToken(r.Context(), store.EnrollmentToken{
		TokenHash: hash, Label: strings.TrimSpace(request.Label), CreatedBy: username,
		ExpiresAt: expires,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not save token")
		return
	}
	s.audit(r.Context(), username, "enrollment_token.create", request.Label, "allowed", nil)
	writeJSON(w, http.StatusCreated, map[string]any{
		"token": raw, "expires_at": expires.UTC(),
		"install_hint": "argus-agent enroll --server https://sec.tri.local --state-dir /var/lib/argus-agent --token <TOKEN>",
	})
}

func (s *server) listDevices(w http.ResponseWriter, r *http.Request, username string) {
	devices, err := s.Store.ListDevices(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list devices")
		return
	}
	out := make([]deviceView, 0, len(devices))
	for _, device := range devices {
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
	events, err := s.Store.ListEvents(r.Context(), "", 100)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load dashboard")
		return
	}
	deviceViews := make([]deviceView, 0, len(devices))
	online := 0
	for _, device := range devices {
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
		var parsed int
		if _, err := fmt.Sscanf(raw, "%d", &parsed); err != nil || parsed < 1 || parsed > 500 {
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
	events, err := s.Store.ListEvents(r.Context(), deviceID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list events")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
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
	_, err = s.Store.EnrollDevice(r.Context(), tokenHash, store.Device{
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
		"device_id": deviceID, "certificate_pem": string(certPEM),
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
	result, err := s.Store.AcceptBatch(r.Context(), clientID, batch, s.Now())
	if err != nil {
		if errors.Is(err, store.ErrChainMismatch) || errors.Is(err, store.ErrBatchConflict) {
			writeError(w, http.StatusConflict, "chain_conflict", "event chain continuity failed")
		} else {
			writeError(w, http.StatusInternalServerError, "internal_error", "could not store event batch")
		}
		return
	}
	writeJSON(w, http.StatusOK, result)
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
	_ = s.Store.WriteAudit(ctx, store.AuditRecord{
		Actor: actor, Action: action, Target: target, Result: result,
		OccurredAt: s.Now(), Details: details,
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
	return err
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
	mu      sync.Mutex
	entries map[string]loginAttempt
}

type loginAttempt struct {
	failures     int
	blockedUntil time.Time
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{entries: make(map[string]loginAttempt)}
}

func (l *loginLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.entries[key].blockedUntil.After(now)
}

func (l *loginLimiter) fail(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry := l.entries[key]
	entry.failures++
	if entry.failures >= 5 {
		entry.blockedUntil = now.Add(5 * time.Minute)
		entry.failures = 0
	}
	l.entries[key] = entry
}

func (l *loginLimiter) succeed(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}
