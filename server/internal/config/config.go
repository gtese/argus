package config

import (
	"fmt"
	"net"
	"net/url"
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
	return Config{
		ListenAddr: adminAddr, AdminAddr: adminAddr, AgentAddr: agentAddr,
		DatabaseURL:   strings.TrimSpace(getenv("ARGUS_DATABASE_URL")),
		AdminUsername: username, AdminPasswordHash: strings.TrimSpace(getenv("ARGUS_ADMIN_PASSWORD_HASH")),
		SessionSecret: getenv("ARGUS_SESSION_SECRET"), SessionTTL: ttl,
		CACert:        strings.TrimSpace(getenv("ARGUS_CA_CERT")),
		CAKey:         strings.TrimSpace(getenv("ARGUS_CA_KEY")),
		CARootCert:    strings.TrimSpace(getenv("ARGUS_CA_ROOT_CERT")),
		AllowedOrigin: allowedOrigin,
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
	switch {
	case c.DatabaseURL == "":
		return fmt.Errorf("ARGUS_DATABASE_URL is required")
	case c.AdminPasswordHash == "":
		return fmt.Errorf("ARGUS_ADMIN_PASSWORD_HASH is required")
	case len(c.SessionSecret) < 32:
		return fmt.Errorf("ARGUS_SESSION_SECRET must be at least 32 bytes")
	case c.CACert == "" || c.CAKey == "" || c.CARootCert == "":
		return fmt.Errorf("ARGUS_CA_CERT, ARGUS_CA_KEY, and ARGUS_CA_ROOT_CERT are required")
	case c.AllowedOrigin != "https://sec.tri.local":
		u, err := url.Parse(c.AllowedOrigin)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("ARGUS_ALLOWED_ORIGIN must be a bare HTTPS origin")
		}
		return nil
	default:
		return nil
	}
}
