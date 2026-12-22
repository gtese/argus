package config

import (
	"testing"
	"time"
)

func TestLoadUsesSafeDefaults(t *testing.T) {
	cfg, err := Load(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddr != "127.0.0.1:8080" {
		t.Fatalf("ListenAddr = %q", cfg.ListenAddr)
	}
	if cfg.AllowedOrigin != "https://sec.tri.local" {
		t.Fatalf("AllowedOrigin = %q", cfg.AllowedOrigin)
	}
	if cfg.AlertInterval.String() != "1m0s" || cfg.ClientOfflineAfter.String() != "15m0s" ||
		cfg.CertificateWarning.String() != "720h0m0s" || cfg.QueueWarningPercent != 80 {
		t.Fatalf("alert rule defaults = %#v", cfg)
	}
	if cfg.SystemChangeAlerts || cfg.RemoteSessionBytes != 1<<20 {
		t.Fatalf("user-transfer alert defaults = %#v", cfg)
	}
}

func TestLoadParsesAlertRuleThresholds(t *testing.T) {
	values := map[string]string{
		"ARGUS_ALERT_INTERVAL":             "10s",
		"ARGUS_CLIENT_OFFLINE_AFTER":       "20m",
		"ARGUS_CERTIFICATE_WARNING":        "168h",
		"ARGUS_QUEUE_WARNING_PERCENT":      "75.5",
		"ARGUS_SYSTEM_CHANGE_ALERTS":       "true",
		"ARGUS_REMOTE_SESSION_ALERT_BYTES": "5242880",
	}
	cfg, err := Load(func(key string) string { return values[key] })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AlertInterval != 10*time.Second || cfg.ClientOfflineAfter != 20*time.Minute ||
		cfg.CertificateWarning != 168*time.Hour || cfg.QueueWarningPercent != 75.5 ||
		!cfg.SystemChangeAlerts || cfg.RemoteSessionBytes != 5242880 {
		t.Fatalf("alert rule config = %#v", cfg)
	}
}

func TestLoadRejectsInvalidAlertRuleThreshold(t *testing.T) {
	if _, err := Load(func(key string) string {
		if key == "ARGUS_QUEUE_WARNING_PERCENT" {
			return "101"
		}
		return ""
	}); err == nil {
		t.Fatal("Load accepted queue threshold above 100")
	}
}

func TestLoadRejectsNonLoopbackWithoutExplicitOverride(t *testing.T) {
	_, err := Load(func(key string) string {
		if key == "ARGUS_LISTEN_ADDR" {
			return "0.0.0.0:8080"
		}
		return ""
	})
	if err == nil {
		t.Fatal("Load() accepted non-loopback bind without override")
	}
}

func TestLoadParsesOIDCConfiguration(t *testing.T) {
	values := map[string]string{
		"ARGUS_OIDC_ENABLED":       "true",
		"ARGUS_OIDC_ISSUER":        "https://sso.tri.local/realms/tri",
		"ARGUS_OIDC_CLIENT_ID":     "sec",
		"ARGUS_OIDC_CLIENT_SECRET": "client-secret",
		"ARGUS_OIDC_REDIRECT_URL":  "https://sec.tri.local/api/v1/auth/oidc/callback",
		"ARGUS_OIDC_ADMIN_USERS":   "PanHongYang, wangxinyao,panhongyang",
	}
	cfg, err := Load(func(key string) string { return values[key] })
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.OIDCEnabled || cfg.OIDCClientID != "sec" || cfg.OIDCRedirectURL == "" {
		t.Fatalf("OIDC config = %#v", cfg)
	}
	if len(cfg.OIDCAdminUsers) != 2 || cfg.OIDCAdminUsers[0] != "panhongyang" || cfg.OIDCAdminUsers[1] != "wangxinyao" {
		t.Fatalf("OIDCAdminUsers = %#v", cfg.OIDCAdminUsers)
	}
}

func TestLoadRejectsInvalidOIDCAdminUsername(t *testing.T) {
	if _, err := Load(func(key string) string {
		if key == "ARGUS_OIDC_ADMIN_USERS" {
			return "alice,../../root"
		}
		return ""
	}); err == nil {
		t.Fatal("Load accepted an invalid OIDC admin username")
	}
}

func TestValidateServerRejectsIncompleteOIDC(t *testing.T) {
	cfg := Config{
		DatabaseURL: "postgres://example", AdminPasswordHash: "hash",
		SessionSecret: "01234567890123456789012345678901",
		CACert:        "ca", CAKey: "key", CARootCert: "root",
		AllowedOrigin: "https://sec.tri.local", OIDCEnabled: true,
		OIDCIssuer:   "https://sso.tri.local/realms/tri",
		OIDCClientID: "sec", OIDCRedirectURL: "https://sec.tri.local/api/v1/auth/oidc/callback",
	}
	if err := cfg.ValidateServer(); err == nil {
		t.Fatal("ValidateServer accepted OIDC without client secret")
	}
}

func TestLoadParsesArchiveAndFingerprintConfiguration(t *testing.T) {
	values := map[string]string{
		"ARGUS_FINGERPRINT_PUBLIC_KEY":      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"ARGUS_FINGERPRINT_ALLOWED_KEY_IDS": "fp-key-01, fp-key-02",
		"ARGUS_ARCHIVE_DIR":                 "/var/lib/argus/archive",
		"ARGUS_ARCHIVE_ENCRYPTION_KEY":      "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
		"ARGUS_ARCHIVE_SIGNING_KEY":         "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
		"ARGUS_ARCHIVE_ONLINE_DAYS":         "30",
		"ARGUS_ARCHIVE_RETENTION_DAYS":      "180",
		"ARGUS_ARCHIVE_INTERVAL":            "30m",
		"ARGUS_ARCHIVE_BATCH_SIZE":          "2500",
		"ARGUS_ARCHIVE_DRY_RUN":             "true",
	}
	cfg, err := Load(func(key string) string { return values[key] })
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.ArchiveConfigured() || !cfg.ArchiveDryRun || cfg.ArchiveBatchSize != 2500 || cfg.ArchiveInterval.String() != "30m0s" {
		t.Fatalf("archive config = %#v", cfg)
	}
	if cfg.FingerprintPublicKey == "" {
		t.Fatal("fingerprint public key missing")
	}
	if len(cfg.FingerprintKeyIDs) != 2 {
		t.Fatalf("fingerprint key IDs = %#v", cfg.FingerprintKeyIDs)
	}
	if _, ok := cfg.FingerprintKeyIDs["fp-key-02"]; !ok {
		t.Fatal("second fingerprint key ID missing")
	}
}

func TestLoadRejectsInvalidFingerprintKeyID(t *testing.T) {
	_, err := Load(func(key string) string {
		if key == "ARGUS_FINGERPRINT_ALLOWED_KEY_IDS" {
			return "valid-key,bad key"
		}
		return ""
	})
	if err == nil {
		t.Fatal("Load accepted invalid fingerprint key ID")
	}
}

func TestLoadRejectsInvalidArchiveRetention(t *testing.T) {
	values := map[string]string{
		"ARGUS_ARCHIVE_ONLINE_DAYS":    "180",
		"ARGUS_ARCHIVE_RETENTION_DAYS": "30",
	}
	if _, err := Load(func(key string) string { return values[key] }); err == nil {
		t.Fatal("Load accepted retention shorter than online period")
	}
}
