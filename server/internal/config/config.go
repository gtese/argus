package config

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ListenAddr           string
	AdminAddr            string
	AgentAddr            string
	DatabaseURL          string
	AdminUsername        string
	AdminPasswordHash    string
	SessionSecret        string
	SessionTTL           time.Duration
	CACert               string
	CAKey                string
	CARootCert           string
	AllowedOrigin        string
	OIDCEnabled          bool
	OIDCIssuer           string
	OIDCClientID         string
	OIDCClientSecret     string
	OIDCRedirectURL      string
	OIDCAdminUsers       []string
	FingerprintPublicKey string
	FingerprintKeyIDs    map[string]struct{}
	ArchiveDirectory     string
	ArchiveEncryptionKey string
	ArchiveSigningKey    string
	ArchiveOnlineDays    int
	ArchiveRetentionDays int
	ArchiveInterval      time.Duration
	ArchiveBatchSize     int
	ArchiveDryRun        bool
	ScanAllowedCIDRs     []string
	ScanExcludedIPs      []string
	PlatformIP           string
	ReleaseDirectory     string
	ReleasePublicKey     string
	IPIntelligenceURL    string
	CredentialMasterKey  string
	AlertInterval        time.Duration
	ClientOfflineAfter   time.Duration
	CertificateWarning   time.Duration
	QueueWarningPercent  float64
	SystemChangeAlerts   bool
	RemoteSessionBytes   int64
}

func Load(getenv func(string) string) (Config, error) {
	adminAddr := strings.TrimSpace(getenv("ARGUS_ADMIN_ADDR"))
	if adminAddr == "" {
		adminAddr = strings.TrimSpace(getenv("ARGUS_LISTEN_ADDR"))
	}
	if adminAddr == "" {
		adminAddr = "127.0.0.1:8080"
	}
	agentAddr := strings.TrimSpace(getenv("ARGUS_AGENT_ADDR"))
	if agentAddr == "" {
		agentAddr = "127.0.0.1:8081"
	}
	if err := validateLoopback("ARGUS_ADMIN_ADDR", adminAddr, getenv); err != nil {
		return Config{}, err
	}
	if err := validateLoopback("ARGUS_AGENT_ADDR", agentAddr, getenv); err != nil {
		return Config{}, err
	}
	username := strings.TrimSpace(getenv("ARGUS_ADMIN_USERNAME"))
	if username == "" {
		username = "admin"
	}
	ttl := 8 * time.Hour
	allowedOrigin := strings.TrimSpace(getenv("ARGUS_ALLOWED_ORIGIN"))
	if allowedOrigin == "" {
		allowedOrigin = "https://sec.tri.local"
	}
	oidcEnabled := false
	if raw := strings.TrimSpace(getenv("ARGUS_OIDC_ENABLED")); raw != "" {
		var err error
		oidcEnabled, err = strconv.ParseBool(raw)
		if err != nil {
			return Config{}, fmt.Errorf("ARGUS_OIDC_ENABLED: %w", err)
		}
	}
	oidcIssuer := strings.TrimSpace(getenv("ARGUS_OIDC_ISSUER"))
	if oidcIssuer == "" {
		oidcIssuer = "https://sso.tri.local/realms/tri"
	}
	oidcClientID := strings.TrimSpace(getenv("ARGUS_OIDC_CLIENT_ID"))
	if oidcClientID == "" {
		oidcClientID = "sec"
	}
	oidcRedirect := strings.TrimSpace(getenv("ARGUS_OIDC_REDIRECT_URL"))
	if oidcRedirect == "" {
		oidcRedirect = "https://sec.tri.local/api/v1/auth/oidc/callback"
	}
	oidcAdminUsers, err := parseOIDCAdminUsers(getenv("ARGUS_OIDC_ADMIN_USERS"))
	if err != nil {
		return Config{}, err
	}
	archiveOnlineDays, err := positiveIntEnv(getenv, "ARGUS_ARCHIVE_ONLINE_DAYS", 30)
	if err != nil {
		return Config{}, err
	}
	archiveRetentionDays, err := positiveIntEnv(getenv, "ARGUS_ARCHIVE_RETENTION_DAYS", 180)
	if err != nil {
		return Config{}, err
	}
	if archiveRetentionDays <= archiveOnlineDays {
		return Config{}, fmt.Errorf("ARGUS_ARCHIVE_RETENTION_DAYS must exceed ARGUS_ARCHIVE_ONLINE_DAYS")
	}
	archiveBatchSize, err := positiveIntEnv(getenv, "ARGUS_ARCHIVE_BATCH_SIZE", 5000)
	if err != nil {
		return Config{}, err
	}
	if archiveBatchSize > 50000 {
		return Config{}, fmt.Errorf("ARGUS_ARCHIVE_BATCH_SIZE must not exceed 50000")
	}
	archiveInterval := time.Hour
	if raw := strings.TrimSpace(getenv("ARGUS_ARCHIVE_INTERVAL")); raw != "" {
		archiveInterval, err = time.ParseDuration(raw)
		if err != nil || archiveInterval < time.Minute {
			return Config{}, fmt.Errorf("ARGUS_ARCHIVE_INTERVAL must be a duration of at least 1m")
		}
	}
	fingerprintKeyIDs, err := parseFingerprintKeyIDs(getenv("ARGUS_FINGERPRINT_ALLOWED_KEY_IDS"))
	if err != nil {
		return Config{}, err
	}
	archiveDryRun := false
	if raw := strings.TrimSpace(getenv("ARGUS_ARCHIVE_DRY_RUN")); raw != "" {
		archiveDryRun, err = strconv.ParseBool(raw)
		if err != nil {
			return Config{}, fmt.Errorf("ARGUS_ARCHIVE_DRY_RUN: %w", err)
		}
	}
	scanAllowed, err := splitList(getenv("ARGUS_SCAN_ALLOWED_CIDRS"), "172.16.50.0/24")
	if err != nil {
		return Config{}, err
	}
	scanExcluded, err := splitList(getenv("ARGUS_SCAN_EXCLUDED_IPS"), "172.16.50.110")
	if err != nil {
		return Config{}, err
	}
	platformIP := strings.TrimSpace(getenv("ARGUS_PLATFORM_IP"))
	if platformIP == "" {
		platformIP = "172.16.50.110"
	}
	alertInterval := time.Minute
	if raw := strings.TrimSpace(getenv("ARGUS_ALERT_INTERVAL")); raw != "" {
		alertInterval, err = time.ParseDuration(raw)
		if err != nil || alertInterval < time.Second {
			return Config{}, fmt.Errorf("ARGUS_ALERT_INTERVAL must be a duration of at least 1s")
		}
	}
	clientOfflineAfter := 15 * time.Minute
	if raw := strings.TrimSpace(getenv("ARGUS_CLIENT_OFFLINE_AFTER")); raw != "" {
		clientOfflineAfter, err = time.ParseDuration(raw)
		if err != nil || clientOfflineAfter < time.Minute {
			return Config{}, fmt.Errorf("ARGUS_CLIENT_OFFLINE_AFTER must be a duration of at least 1m")
		}
	}
	certificateWarning := 30 * 24 * time.Hour
	if raw := strings.TrimSpace(getenv("ARGUS_CERTIFICATE_WARNING")); raw != "" {
		certificateWarning, err = time.ParseDuration(raw)
		if err != nil || certificateWarning <= 0 {
			return Config{}, fmt.Errorf("ARGUS_CERTIFICATE_WARNING must be a positive duration")
		}
	}
	queueWarning := 80.0
	if raw := strings.TrimSpace(getenv("ARGUS_QUEUE_WARNING_PERCENT")); raw != "" {
		queueWarning, err = strconv.ParseFloat(raw, 64)
		if err != nil || queueWarning <= 0 || queueWarning > 100 {
			return Config{}, fmt.Errorf("ARGUS_QUEUE_WARNING_PERCENT must be in (0,100]")
		}
	}
	systemChangeAlerts := false
	if raw := strings.TrimSpace(getenv("ARGUS_SYSTEM_CHANGE_ALERTS")); raw != "" {
		systemChangeAlerts, err = strconv.ParseBool(raw)
		if err != nil {
			return Config{}, fmt.Errorf("ARGUS_SYSTEM_CHANGE_ALERTS: %w", err)
		}
	}
	remoteSessionBytes := int64(1 << 20)
	if raw := strings.TrimSpace(getenv("ARGUS_REMOTE_SESSION_ALERT_BYTES")); raw != "" {
		remoteSessionBytes, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || remoteSessionBytes <= 0 {
			return Config{}, fmt.Errorf("ARGUS_REMOTE_SESSION_ALERT_BYTES must be a positive integer")
		}
	}
	ipIntelligenceURL := strings.TrimSpace(getenv("ARGUS_IP_INTEL_URL"))
	if ipIntelligenceURL == "" {
		ipIntelligenceURL = "https://ipwho.is"
	}
	return Config{
		ListenAddr: adminAddr, AdminAddr: adminAddr, AgentAddr: agentAddr,
		DatabaseURL:   strings.TrimSpace(getenv("ARGUS_DATABASE_URL")),
		AdminUsername: username, AdminPasswordHash: strings.TrimSpace(getenv("ARGUS_ADMIN_PASSWORD_HASH")),
		SessionSecret: getenv("ARGUS_SESSION_SECRET"), SessionTTL: ttl,
		CACert:        strings.TrimSpace(getenv("ARGUS_CA_CERT")),
		CAKey:         strings.TrimSpace(getenv("ARGUS_CA_KEY")),
		CARootCert:    strings.TrimSpace(getenv("ARGUS_CA_ROOT_CERT")),
		AllowedOrigin: allowedOrigin,
		OIDCEnabled:   oidcEnabled, OIDCIssuer: oidcIssuer, OIDCClientID: oidcClientID,
		OIDCClientSecret: getenv("ARGUS_OIDC_CLIENT_SECRET"), OIDCRedirectURL: oidcRedirect,
		OIDCAdminUsers:       oidcAdminUsers,
		FingerprintPublicKey: strings.TrimSpace(getenv("ARGUS_FINGERPRINT_PUBLIC_KEY")),
		FingerprintKeyIDs:    fingerprintKeyIDs,
		ArchiveDirectory:     strings.TrimSpace(getenv("ARGUS_ARCHIVE_DIR")),
		ArchiveEncryptionKey: strings.TrimSpace(getenv("ARGUS_ARCHIVE_ENCRYPTION_KEY")),
		ArchiveSigningKey:    strings.TrimSpace(getenv("ARGUS_ARCHIVE_SIGNING_KEY")),
		ArchiveOnlineDays:    archiveOnlineDays, ArchiveRetentionDays: archiveRetentionDays,
		ArchiveInterval: archiveInterval, ArchiveBatchSize: archiveBatchSize, ArchiveDryRun: archiveDryRun,
		ScanAllowedCIDRs: scanAllowed, ScanExcludedIPs: scanExcluded, PlatformIP: platformIP,
		ReleaseDirectory:    strings.TrimSpace(getenv("ARGUS_RELEASE_DIR")),
		ReleasePublicKey:    strings.TrimSpace(getenv("ARGUS_RELEASE_PUBLIC_KEY")),
		IPIntelligenceURL:   ipIntelligenceURL,
		CredentialMasterKey: strings.TrimSpace(getenv("ARGUS_CREDENTIAL_MASTER_KEY")),
		AlertInterval:       alertInterval, ClientOfflineAfter: clientOfflineAfter,
		CertificateWarning: certificateWarning, QueueWarningPercent: queueWarning,
		SystemChangeAlerts: systemChangeAlerts, RemoteSessionBytes: remoteSessionBytes,
	}, nil
}

func splitList(raw, fallback string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		raw = fallback
	}
	var out []string
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if len(item) > 128 {
			return nil, fmt.Errorf("allowlist/exclusion item is too long")
		}
		out = append(out, item)
	}
	return out, nil
}

var fingerprintKeyIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func parseOIDCAdminUsers(raw string) ([]string, error) {
	seen := make(map[string]struct{})
	var out []string
	for _, item := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	}) {
		username := strings.ToLower(strings.TrimSpace(item))
		if username == "" {
			continue
		}
		if len(username) > 255 || strings.ContainsAny(username, "/\\") {
			return nil, fmt.Errorf("ARGUS_OIDC_ADMIN_USERS contains an invalid username")
		}
		for _, r := range username {
			if r < 0x20 || r == 0x7f {
				return nil, fmt.Errorf("ARGUS_OIDC_ADMIN_USERS contains an invalid username")
			}
		}
		if _, ok := seen[username]; ok {
			continue
		}
		seen[username] = struct{}{}
		out = append(out, username)
	}
	return out, nil
}

func parseFingerprintKeyIDs(raw string) (map[string]struct{}, error) {
	out := make(map[string]struct{})
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if !fingerprintKeyIDPattern.MatchString(item) {
			return nil, fmt.Errorf("ARGUS_FINGERPRINT_ALLOWED_KEY_IDS contains an invalid key id")
		}
		out[item] = struct{}{}
	}
	return out, nil
}

func positiveIntEnv(getenv func(string) string, name string, fallback int) (int, error) {
	raw := strings.TrimSpace(getenv(name))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", name)
	}
	return value, nil
}

func (c Config) ArchiveConfigured() bool {
	return c.ArchiveDirectory != "" && c.ArchiveEncryptionKey != "" && c.ArchiveSigningKey != ""
}

func validateLoopback(name, addr string, getenv func(string) string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	ip := net.ParseIP(host)
	if !strings.EqualFold(getenv("ARGUS_ALLOW_NON_LOOPBACK"), "true") && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("%s must bind to loopback unless ARGUS_ALLOW_NON_LOOPBACK=true", name)
	}
	return nil
}

func (c Config) ValidateServer() error {
	if c.DatabaseURL == "" {
		return fmt.Errorf("ARGUS_DATABASE_URL is required")
	}
	if c.AdminPasswordHash == "" {
		return fmt.Errorf("ARGUS_ADMIN_PASSWORD_HASH is required")
	}
	if len(c.SessionSecret) < 32 {
		return fmt.Errorf("ARGUS_SESSION_SECRET must be at least 32 bytes")
	}
	if c.CACert == "" || c.CAKey == "" || c.CARootCert == "" {
		return fmt.Errorf("ARGUS_CA_CERT, ARGUS_CA_KEY, and ARGUS_CA_ROOT_CERT are required")
	}
	if c.AllowedOrigin != "https://sec.tri.local" {
		u, err := url.Parse(c.AllowedOrigin)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("ARGUS_ALLOWED_ORIGIN must be a bare HTTPS origin")
		}
	}
	if c.OIDCEnabled {
		if c.OIDCClientSecret == "" {
			return fmt.Errorf("ARGUS_OIDC_CLIENT_SECRET is required when OIDC is enabled")
		}
		if err := validateHTTPSURL("ARGUS_OIDC_ISSUER", c.OIDCIssuer); err != nil {
			return err
		}
		if err := validateHTTPSURL("ARGUS_OIDC_REDIRECT_URL", c.OIDCRedirectURL); err != nil {
			return err
		}
	}
	archiveParts := 0
	for _, value := range []string{c.ArchiveDirectory, c.ArchiveEncryptionKey, c.ArchiveSigningKey} {
		if value != "" {
			archiveParts++
		}
	}
	if archiveParts != 0 && archiveParts != 3 {
		return fmt.Errorf("ARGUS_ARCHIVE_DIR, ARGUS_ARCHIVE_ENCRYPTION_KEY, and ARGUS_ARCHIVE_SIGNING_KEY must be configured together")
	}
	return nil
}

func validateHTTPSURL(name, value string) error {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Fragment != "" {
		return fmt.Errorf("%s must be a valid HTTPS URL", name)
	}
	return nil
}
