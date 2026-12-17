package gatewayrelay

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

const maxSquidLineBytes = 64 << 10

type ParseInput struct {
	Line       string
	SourceName string
	Policy     string
	GatewayID  string
	FileID     string
	Offset     int64
}

// GatewaySummaryID creates a deterministic RFC 4122-shaped UUID from the
// immutable source position. Retried batches retain their IDs without relying
// on a random source.
func GatewaySummaryID(gatewayID, sourceName, fileID string, offset int64) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("argus-gateway-summary\x00%s\x00%s\x00%s\x00%d",
		gatewayID, sourceName, fileID, offset)))
	sum[6] = (sum[6] & 0x0f) | 0x50
	sum[8] = (sum[8] & 0x3f) | 0x80
	hexValue := hex.EncodeToString(sum[:16])
	return hexValue[0:8] + "-" + hexValue[8:12] + "-" + hexValue[12:16] + "-" + hexValue[16:20] + "-" + hexValue[20:32]
}

func parseGatewayTimestamp(raw string) (time.Time, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 2 || len(parts[1]) != 3 {
		return time.Time{}, fmt.Errorf("invalid timestamp")
	}
	seconds, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || seconds < 946684800 || seconds > 4102444800 {
		return time.Time{}, fmt.Errorf("invalid timestamp")
	}
	millis, err := strconv.Atoi(parts[1])
	if err != nil || millis < 0 || millis > 999 {
		return time.Time{}, fmt.Errorf("invalid timestamp")
	}
	return time.Unix(seconds, int64(millis)*int64(time.Millisecond)).UTC(), nil
}

func parseOptionalUint(raw string, bits int) (*uint64, error) {
	if raw == "-" {
		return nil, nil
	}
	value, err := strconv.ParseUint(raw, 10, bits)
	if err != nil {
		return nil, err
	}
	return &value, nil
}

func parseTarget(method, raw string) (domain, destinationIP, protocol string, port uint16, err error) {
	if method == "CONNECT" {
		if strings.ContainsAny(raw, "/?#@") {
			return "", "", "", 0, fmt.Errorf("invalid CONNECT authority")
		}
		host, portText, splitErr := net.SplitHostPort(raw)
		if splitErr != nil {
			if strings.Count(raw, ":") == 0 {
				host, portText = raw, "443"
			} else {
				return "", "", "", 0, fmt.Errorf("invalid CONNECT target")
			}
		}
		parsedPort, parseErr := strconv.ParseUint(portText, 10, 16)
		if parseErr != nil || parsedPort == 0 {
			return "", "", "", 0, fmt.Errorf("invalid CONNECT port")
		}
		host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
		if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
			return "", addr.String(), "tcp", uint16(parsedPort), nil
		}
		return host, "", "tcp", uint16(parsedPort), nil
	}

	parsed, parseErr := url.Parse(raw)
	if parseErr != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", "", "", 0, fmt.Errorf("invalid HTTP target")
	}
	protocol = strings.ToLower(parsed.Scheme)
	if protocol != "http" && protocol != "https" {
		return "", "", "", 0, fmt.Errorf("unsupported HTTP scheme")
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(parsed.Hostname())), ".")
	if host == "" {
		return "", "", "", 0, fmt.Errorf("missing HTTP host")
	}
	defaultPort := uint16(80)
	if protocol == "https" {
		defaultPort = 443
	}
	port = defaultPort
	if rawPort := parsed.Port(); rawPort != "" {
		parsedPort, parseErr := strconv.ParseUint(rawPort, 10, 16)
		if parseErr != nil || parsedPort == 0 {
			return "", "", "", 0, fmt.Errorf("invalid HTTP port")
		}
		port = uint16(parsedPort)
	}
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		return "", addr.String(), protocol, port, nil
	}
	return host, "", protocol, port, nil
}

// ParseSquidLine extracts only bounded summary metadata from the default
// Squid access-log layout and the repository's strict_audit layout. Errors
// never contain the original line.
func ParseSquidLine(input ParseInput) (v1.GatewaySummary, error) {
	if len(input.Line) == 0 || len(input.Line) > maxSquidLineBytes {
		return v1.GatewaySummary{}, fmt.Errorf("invalid line length")
	}
	fields := strings.Fields(input.Line)
	if len(fields) != 10 {
		return v1.GatewaySummary{}, fmt.Errorf("unexpected Squid field count")
	}
	collectedAt, err := parseGatewayTimestamp(fields[0])
	if err != nil {
		return v1.GatewaySummary{}, err
	}
	duration, err := parseOptionalUint(fields[1], 40)
	if err != nil {
		return v1.GatewaySummary{}, fmt.Errorf("invalid elapsed time")
	}
	source, err := netip.ParseAddr(fields[2])
	if err != nil {
		return v1.GatewaySummary{}, fmt.Errorf("invalid source address")
	}
	statusParts := strings.SplitN(fields[3], "/", 2)
	if len(statusParts) != 2 {
		return v1.GatewaySummary{}, fmt.Errorf("invalid status")
	}
	statusCode, statusErr := strconv.Atoi(statusParts[1])
	action := v1.GatewayActionBlocked
	if statusErr == nil && statusCode >= 200 && statusCode < 400 &&
		!strings.Contains(strings.ToUpper(statusParts[0]), "DENIED") {
		action = v1.GatewayActionAllowed
	}
	responseBytes, err := parseOptionalUint(fields[4], 40)
	if err != nil {
		return v1.GatewaySummary{}, fmt.Errorf("invalid response size")
	}
	method := strings.ToUpper(fields[5])
	if method == "" || len(method) > 12 {
		return v1.GatewaySummary{}, fmt.Errorf("invalid method")
	}
	for _, char := range method {
		if char < 'A' || char > 'Z' {
			return v1.GatewaySummary{}, fmt.Errorf("invalid method")
		}
	}
	domain, destinationIP, protocol, port, err := parseTarget(method, fields[6])
	if err != nil {
		return v1.GatewaySummary{}, err
	}
	if hierarchy := strings.SplitN(fields[8], "/", 2); len(hierarchy) == 2 {
		if address, parseErr := netip.ParseAddr(hierarchy[1]); parseErr == nil {
			destinationIP = address.String()
		}
	}
	summary := v1.GatewaySummary{
		ID:          GatewaySummaryID(input.GatewayID, input.SourceName, input.FileID, input.Offset),
		CollectedAt: collectedAt, SourceIP: source.String(),
		DestinationIP: destinationIP, DestinationDomain: domain, DestinationPort: port,
		Protocol: protocol, Action: action, PolicyLabel: input.Policy,
		DurationMillis: duration, ResponseBytes: responseBytes,
	}
	return v1.NormalizeGatewaySummary(summary)
}
