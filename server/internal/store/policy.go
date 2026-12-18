package store

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func alertObservedAt(event v1.Event, receivedAt time.Time) time.Time {
	if event.ClockTrust == v1.ClockTrustReliable && !event.CollectedAt.IsZero() {
		return event.CollectedAt.UTC()
	}
	return receivedAt.UTC()
}

// NormalizeRule validates and canonicalizes an administrator destination rule.
func NormalizeRule(ruleType, value string) (string, error) {
	ruleType = strings.ToLower(strings.TrimSpace(ruleType))
	value = strings.TrimSpace(value)
	switch ruleType {
	case "ip":
		addr, err := netip.ParseAddr(value)
		if err != nil {
			return "", fmt.Errorf("invalid IP address: %w", err)
		}
		return addr.Unmap().String(), nil
	case "cidr":
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return "", fmt.Errorf("invalid CIDR: %w", err)
		}
		return prefix.Masked().String(), nil
	case "domain":
		return normalizeDomainRule(value)
	default:
		return "", fmt.Errorf("type must be ip, cidr, or domain")
	}
}

func normalizeDomainRule(value string) (string, error) {
	value = strings.TrimSuffix(strings.ToLower(value), ".")
	if strings.HasPrefix(value, "*.") {
		value = "*." + strings.TrimPrefix(value, "*.")
	}
	if value == "" || len(value) > 253 {
		return "", fmt.Errorf("invalid domain length")
	}
	domain := strings.TrimPrefix(value, "*.")
	if domain == "" || len(domain) > 253 {
		return "", fmt.Errorf("invalid domain")
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid domain label")
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
				return "", fmt.Errorf("domain must use lowercase ASCII or punycode")
			}
		}
	}
	return value, nil
}

func ruleMatchesDestination(rule DestinationRule, addr netip.Addr, domain string) bool {
	switch rule.RuleType {
	case "ip":
		expected, err := netip.ParseAddr(rule.Value)
		return err == nil && addr.IsValid() && addr.Unmap() == expected.Unmap()
	case "cidr":
		prefix, err := netip.ParsePrefix(rule.Value)
		return err == nil && addr.IsValid() && prefix.Contains(addr.Unmap())
	case "domain":
		domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
		if domain == "" {
			return false
		}
		ruleValue := strings.TrimSuffix(strings.ToLower(rule.Value), ".")
		if strings.HasPrefix(ruleValue, "*.") {
			suffix := strings.TrimPrefix(ruleValue, "*")
			return strings.HasSuffix(domain, suffix) && len(domain) > len(suffix)
		}
		// A bare domain rule covers the domain itself and its descendants.
		// Operators should not need a separate wildcard entry for googleapis.com
		// and *.googleapis.com.
		return domain == ruleValue || strings.HasSuffix(domain, "."+ruleValue)
	default:
		return false
	}
}

// ClassifyDestination returns internal when either the destination IP or the
// observed domain matches a rule, matching the approved phase-one policy.
func ClassifyDestination(flow *v1.Flow, rules []DestinationRule) string {
	if flow == nil {
		return ""
	}
	// A configured HTTP proxy IP is an intermediate hop, not the final
	// destination. Judge proxied traffic by its observed target domain. An
	// unknown proxied domain remains external rather than becoming trusted
	// merely because the proxy itself is in an internal CIDR.
	if flow.ViaProxy {
		for _, rule := range rules {
			if ruleMatchesDestination(rule, netip.Addr{}, flow.Domain) {
				return "internal"
			}
		}
		return "external"
	}
	addr, _ := netip.ParseAddr(flow.DestinationIP)
	for _, rule := range rules {
		if ruleMatchesDestination(rule, addr, flow.Domain) {
			return "internal"
		}
	}
	return "external"
}
