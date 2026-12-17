package gatewayrelay

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

const (
	parserGatewayID = "0190f5be-6c00-7000-8000-000000000010"
	parserFileID    = "7:12345"
)

func parseFixture(t *testing.T, line, source, policy string, offset int64) v1.GatewaySummary {
	t.Helper()
	summary, err := ParseSquidLine(ParseInput{
		Line: line, SourceName: source, Policy: policy,
		GatewayID: parserGatewayID, FileID: parserFileID, Offset: offset,
	})
	if err != nil {
		t.Fatal(err)
	}
	return summary
}

func TestParseSquidConnectLineAndDeterministicID(t *testing.T) {
	line := "1765931523.123 250 172.16.50.135 TCP_TUNNEL/200 8192 CONNECT chatgpt.com:443 - HIER_DIRECT/203.0.113.9 -"
	first := parseFixture(t, line, "squid-ai", "squid-ai", 100)
	if first.CollectedAt != time.Unix(1765931523, 123_000_000).UTC() {
		t.Fatalf("collected_at = %s", first.CollectedAt)
	}
	if first.SourceIP != "172.16.50.135" || first.DestinationDomain != "chatgpt.com" ||
		first.DestinationIP != "203.0.113.9" || first.DestinationPort != 443 ||
		first.Protocol != "tcp" || first.Action != v1.GatewayActionAllowed {
		t.Fatalf("unexpected summary: %+v", first)
	}
	if first.DurationMillis == nil || *first.DurationMillis != 250 ||
		first.ResponseBytes == nil || *first.ResponseBytes != 8192 {
		t.Fatalf("numeric metadata = %+v", first)
	}
	second := parseFixture(t, line, "squid-ai", "squid-ai", 100)
	if first.ID != second.ID {
		t.Fatalf("same position produced different IDs: %s != %s", first.ID, second.ID)
	}
	other := parseFixture(t, line, "squid-ai", "squid-ai", 101)
	if first.ID == other.ID {
		t.Fatal("different offsets produced the same summary ID")
	}
	if _, err := netip.ParseAddr(first.SourceIP); err != nil {
		t.Fatalf("source is not a canonical IP: %v", err)
	}
}

func TestParseSquidHTTPDropsUserinfoPathAndQuery(t *testing.T) {
	line := "1765931523.123 12 172.16.50.135 TCP_MISS/200 42 GET https://secret-user:secret-pass@example.com/upload/private?token=sentinel-value#fragment - HIER_DIRECT/198.51.100.5 text/plain"
	summary := parseFixture(t, line, "squid-strict", "squid-strict", 200)
	if summary.DestinationDomain != "example.com" || summary.DestinationPort != 443 ||
		summary.Protocol != "https" || summary.DestinationIP != "198.51.100.5" {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	raw, err := json.Marshal(summary)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"secret-user", "secret-pass", "private", "sentinel-value", "fragment", "GET"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("summary retained forbidden input %q: %s", forbidden, raw)
		}
	}
}

func TestParseSquidActionsAndInvalidLines(t *testing.T) {
	denied := "1765931523.123 1 172.16.50.135 TCP_DENIED/403 0 CONNECT blocked.example.com:443 - HIER_NONE/- -"
	if got := parseFixture(t, denied, "squid-ai", "squid-ai", 0); got.Action != v1.GatewayActionBlocked {
		t.Fatalf("denied action = %q", got.Action)
	}
	errorTag := "1765931523.123 - 172.16.50.135 NONE/- - CONNECT failed.example.com:443 - HIER_NONE/- -"
	if got := parseFixture(t, errorTag, "squid-ai", "squid-ai", 0); got.Action != v1.GatewayActionBlocked {
		t.Fatalf("NONE/- action = %q", got.Action)
	}
	for _, line := range []string{
		"not-a-log sentinel-secret",
		"1765931523.123 1 172.16.50.135 TCP_MISS/200 1 GET https://example.com/path?token=sentinel-secret - HIER_DIRECT/203.0.113.9 text/plain extra",
		"1765931523.123 1 invalid-source TCP_MISS/200 1 GET http://example.com/ - HIER_DIRECT/203.0.113.9 -",
	} {
		_, err := ParseSquidLine(ParseInput{
			Line: line, SourceName: "ai", Policy: "squid-ai",
			GatewayID: parserGatewayID, FileID: parserFileID, Offset: 0,
		})
		if err == nil {
			t.Fatalf("invalid line was accepted: %q", line)
		}
		if strings.Contains(err.Error(), "sentinel-secret") {
			t.Fatalf("error leaked raw log content: %v", err)
		}
	}
}
