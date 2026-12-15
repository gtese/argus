package config

import "testing"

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
	}
	cfg, err := Load(func(key string) string { return values[key] })
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.OIDCEnabled || cfg.OIDCClientID != "sec" || cfg.OIDCRedirectURL == "" {
		t.Fatalf("OIDC config = %#v", cfg)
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
