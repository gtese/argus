package v1

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

const (
	GatewaySchemaVersion = "1.0"
	MaxGatewaySummaries  = 512

	GatewayActionAllowed = "allowed"
	GatewayActionBlocked = "blocked"

	GatewayContentVisibilityUnknown = "unknown"
)

var (
	uuidValuePattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	gatewayLabel     = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	gatewayPolicy    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
)

// GatewaySummary is the minimum useful observation from an egress gateway.
// It intentionally has no raw URL or free-form attribute map.
type GatewaySummary struct {
	ID                string    `json:"summary_id"`
	CollectedAt       time.Time `json:"collected_at"`
	SourceIP          string    `json:"source_ip"`
	SourcePort        uint16    `json:"source_port,omitempty"`
	DestinationIP     string    `json:"destination_ip,omitempty"`
	DestinationDomain string    `json:"destination_domain,omitempty"`
	DestinationPort   uint16    `json:"destination_port"`
	Protocol          string    `json:"protocol"`
	Action            string    `json:"action"`
	PolicyLabel       string    `json:"policy_label,omitempty"`
	DurationMillis    *uint64   `json:"duration_ms,omitempty"`
	ResponseBytes     *uint64   `json:"response_bytes,omitempty"`
}

// GatewayBatch is signed by the gateway device key and chained to the prior
// accepted batch from that same gateway.
type GatewayBatch struct {
	SchemaVersion string           `json:"schema_version"`
	BatchID       string           `json:"batch_id"`
	GatewayID     string           `json:"gateway_id"`
	PrevChainHash string           `json:"prev_chain_hash"`
	BatchHash     string           `json:"batch_hash"`
	Signature     string           `json:"signature"`
	Summaries     []GatewaySummary `json:"summaries"`
}

func validGatewayUUID(value string) bool {
	return uuidValuePattern.MatchString(value)
}

func validGatewayDomain(value string) bool {
	if value == "" || len(value) > 253 || strings.HasSuffix(value, ".") {
		return false
	}
	if _, err := netip.ParseAddr(value); err == nil {
		return false
	}
	labels := strings.Split(value, ".")
	for _, label := range labels {
		if !gatewayLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func validGatewayProtocol(value string) bool {
	switch value {
	case "http", "https", "tcp", "udp":
		return true
	default:
		return false
	}
}

// NormalizeGatewaySummary validates bounded summary metadata and returns its
// canonical form. It never attempts to infer a URL, hostname, user, or path.
func NormalizeGatewaySummary(summary GatewaySummary) (GatewaySummary, error) {
	if !validGatewayUUID(summary.ID) {
		return GatewaySummary{}, fmt.Errorf("summary_id must be a canonical UUID")
	}
	if summary.CollectedAt.IsZero() || summary.CollectedAt.Year() < 2000 || summary.CollectedAt.Year() > 2100 {
		return GatewaySummary{}, fmt.Errorf("collected_at is outside the supported range")
	}
	summary.CollectedAt = summary.CollectedAt.UTC()

	source, err := netip.ParseAddr(strings.TrimSpace(summary.SourceIP))
	if err != nil {
		return GatewaySummary{}, fmt.Errorf("source_ip: %w", err)
	}
	summary.SourceIP = source.String()

	if strings.TrimSpace(summary.DestinationIP) != "" {
		destination, err := netip.ParseAddr(strings.TrimSpace(summary.DestinationIP))
		if err != nil {
			return GatewaySummary{}, fmt.Errorf("destination_ip: %w", err)
		}
		summary.DestinationIP = destination.String()
	}
	summary.DestinationDomain = strings.ToLower(strings.TrimSpace(summary.DestinationDomain))
	if summary.DestinationDomain == "" && summary.DestinationIP == "" {
		return GatewaySummary{}, fmt.Errorf("a destination domain or IP is required")
	}
	if summary.DestinationDomain != "" && !validGatewayDomain(summary.DestinationDomain) {
		return GatewaySummary{}, fmt.Errorf("destination_domain must be a bare lower-case DNS name")
	}
	if summary.DestinationPort == 0 {
		return GatewaySummary{}, fmt.Errorf("destination_port is required")
	}
	summary.Protocol = strings.ToLower(strings.TrimSpace(summary.Protocol))
	if !validGatewayProtocol(summary.Protocol) {
		return GatewaySummary{}, fmt.Errorf("unsupported protocol %q", summary.Protocol)
	}
	summary.Action = strings.ToLower(strings.TrimSpace(summary.Action))
	if summary.Action != GatewayActionAllowed && summary.Action != GatewayActionBlocked {
		return GatewaySummary{}, fmt.Errorf("action must be allowed or blocked")
	}
	summary.PolicyLabel = strings.TrimSpace(summary.PolicyLabel)
	if summary.PolicyLabel != "" && !gatewayPolicy.MatchString(summary.PolicyLabel) {
		return GatewaySummary{}, fmt.Errorf("policy_label contains unsupported characters")
	}
	if summary.DurationMillis != nil && *summary.DurationMillis > uint64((7*24*time.Hour)/time.Millisecond) {
		return GatewaySummary{}, fmt.Errorf("duration_ms is outside the supported range")
	}
	if summary.ResponseBytes != nil && *summary.ResponseBytes > 1<<50 {
		return GatewaySummary{}, fmt.Errorf("response_bytes is outside the supported range")
	}
	return summary, nil
}

func (s GatewaySummary) Validate() error {
	_, err := NormalizeGatewaySummary(s)
	return err
}

func GatewaySummaryDigest(summary GatewaySummary) (string, error) {
	normalized, err := NormalizeGatewaySummary(summary)
	if err != nil {
		return "", err
	}
	raw, err := CanonicalJSON(normalized)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func GatewayChainHash(previous string, summaries []GatewaySummary) (string, error) {
	if previous != "" && (len(previous) != 64 || !isHex(previous)) {
		return "", fmt.Errorf("previous chain hash must be 64 hex characters")
	}
	h := sha256.New()
	if _, err := io.WriteString(h, previous); err != nil {
		return "", err
	}
	for _, summary := range summaries {
		digest, err := GatewaySummaryDigest(summary)
		if err != nil {
			return "", err
		}
		if _, err := io.WriteString(h, "\n"+digest); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (b GatewayBatch) Validate() error {
	if b.SchemaVersion != GatewaySchemaVersion {
		return fmt.Errorf("schema_version must be %q", GatewaySchemaVersion)
	}
	if !validGatewayUUID(b.BatchID) {
		return fmt.Errorf("batch_id must be a canonical UUID")
	}
	if !validGatewayUUID(b.GatewayID) {
		return fmt.Errorf("gateway_id must be a canonical UUID")
	}
	if b.PrevChainHash != "" && (len(b.PrevChainHash) != 64 || !isHex(b.PrevChainHash)) {
		return fmt.Errorf("prev_chain_hash must be empty or 64 hex characters")
	}
	if len(b.BatchHash) != 64 || !isHex(b.BatchHash) {
		return fmt.Errorf("batch_hash must be 64 hex characters")
	}
	if strings.TrimSpace(b.Signature) == "" {
		return fmt.Errorf("signature is required")
	}
	if len(b.Summaries) == 0 || len(b.Summaries) > MaxGatewaySummaries {
		return fmt.Errorf("summaries must contain between 1 and %d records", MaxGatewaySummaries)
	}
	seen := make(map[string]struct{}, len(b.Summaries))
	for index, summary := range b.Summaries {
		if err := summary.Validate(); err != nil {
			return fmt.Errorf("summaries[%d]: %w", index, err)
		}
		if _, exists := seen[summary.ID]; exists {
			return fmt.Errorf("duplicate summary_id %q", summary.ID)
		}
		seen[summary.ID] = struct{}{}
	}
	return nil
}

// ValidateGatewayDestination accepts only the normalized target forms exposed
// by the contract. The relay must strip paths and queries before calling it.
func ValidateGatewayDestination(domain, ip string) error {
	if domain == "" && ip == "" {
		return fmt.Errorf("a destination domain or IP is required")
	}
	if domain != "" && !validGatewayDomain(domain) {
		return fmt.Errorf("destination_domain must be a bare lower-case DNS name")
	}
	if ip != "" {
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return fmt.Errorf("destination_ip: %w", err)
		}
		if addr.String() != ip {
			return fmt.Errorf("destination_ip must be canonical")
		}
	}
	return nil
}
