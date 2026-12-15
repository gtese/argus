package config

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ListenAddr        string
	AdminAddr         string
	AgentAddr         string
	DatabaseURL       string
	AdminUsername     string
	AdminPasswordHash string
	SessionSecret     string
	SessionTTL        time.Duration
	CACert            string
	CAKey             string
	CARootCert        string
	AllowedOrigin     string
	OIDCEnabled       bool
	OIDCIssuer        string
	OIDCClientID      string
	OIDCClientSecret  string
	OIDCRedirectURL   string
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
	}, nil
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
	return nil
}

func validateHTTPSURL(name, value string) error {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Fragment != "" {
		return fmt.Errorf("%s must be a valid HTTPS URL", name)
	}
	return nil
}
