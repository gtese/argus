package config

import (
	"fmt"
	"net"
	"strings"
)

type Config struct {
	ListenAddr string
}

func Load(getenv func(string) string) (Config, error) {
	addr := strings.TrimSpace(getenv("ARGUS_LISTEN_ADDR"))
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return Config{}, fmt.Errorf("ARGUS_LISTEN_ADDR: %w", err)
	}
	ip := net.ParseIP(host)
	if !strings.EqualFold(getenv("ARGUS_ALLOW_NON_LOOPBACK"), "true") && (ip == nil || !ip.IsLoopback()) {
		return Config{}, fmt.Errorf("ARGUS_LISTEN_ADDR must bind to loopback unless ARGUS_ALLOW_NON_LOOPBACK=true")
	}
	return Config{ListenAddr: addr}, nil
}
