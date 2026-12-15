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
