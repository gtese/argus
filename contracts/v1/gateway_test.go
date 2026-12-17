package v1

import (
	"strings"
	"testing"
	"time"
)

func validGatewaySummary() GatewaySummary {
	duration := uint64(350)
	response := uint64(4096)
	return GatewaySummary{
		ID:                "11111111-1111-4111-8111-111111111111",
		CollectedAt:       time.Date(2026, 12, 18, 1, 2, 3, 0, time.FixedZone("CST", 8*60*60)),
		SourceIP:          "172.16.50.135",
		DestinationDomain: "chatgpt.com",
		DestinationPort:   443,
		Protocol:          "https",
		Action:            GatewayActionAllowed,
		PolicyLabel:       "squid-ai",
		DurationMillis:    &duration,
		ResponseBytes:     &response,
	}
}

func TestGatewaySummaryNormalizationAndDigestStability(t *testing.T) {
	first := validGatewaySummary()
	second := first
	second.CollectedAt = first.CollectedAt.UTC()
	second.SourceIP = "172.16.50.135"
	second.DestinationDomain = strings.ToUpper(first.DestinationDomain)

	a, err := GatewaySummaryDigest(first)
	if err != nil {
		t.Fatal(err)
	}
	b, err := GatewaySummaryDigest(second)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatalf("equivalent summaries produced different digests: %s != %s", a, b)
	}
	normalized, err := NormalizeGatewaySummary(first)
	if err != nil {
		t.Fatal(err)
	}
	if !normalized.CollectedAt.Equal(first.CollectedAt) || normalized.DestinationDomain != "chatgpt.com" {
		t.Fatalf("unexpected normalized value: %+v", normalized)
	}
}

func TestGatewayChainHashBindsPreviousHash(t *testing.T) {
	summary := validGatewaySummary()
	a, err := GatewayChainHash("", []GatewaySummary{summary})
	if err != nil {
		t.Fatal(err)
	}
	b, err := GatewayChainHash(strings.Repeat("0", 64), []GatewaySummary{summary})
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("previous chain hash did not affect the new hash")
	}
	changed := summary
	changed.Action = GatewayActionBlocked
	c, err := GatewayChainHash("", []GatewaySummary{changed})
	if err != nil {
		t.Fatal(err)
	}
	if a == c {
		t.Fatal("action change did not affect the chain hash")
	}
}

func TestGatewaySummaryRejectsURLPathAndQuery(t *testing.T) {
	for _, domain := range []string{
		"https://chatgpt.com",
		"chatgpt.com/path",
		"chatgpt.com?token=secret",
		"user@chatgpt.com",
		"chatgpt.com.",
		"*.chatgpt.com",
		"",
	} {
		summary := validGatewaySummary()
		summary.DestinationDomain = domain
		if domain == "" {
			summary.DestinationIP = ""
		}
		if err := summary.Validate(); err == nil {
			t.Errorf("destination %q was accepted", domain)
		}
	}
}

func TestGatewaySummaryRejectsInvalidInputs(t *testing.T) {
	cases := map[string]func(*GatewaySummary){
		"invalid id":        func(s *GatewaySummary) { s.ID = "summary-1" },
		"invalid source":    func(s *GatewaySummary) { s.SourceIP = "not-an-ip" },
		"invalid dest ip":   func(s *GatewaySummary) { s.DestinationIP = "999.1.1.1" },
		"missing port":      func(s *GatewaySummary) { s.DestinationPort = 0 },
		"invalid protocol":  func(s *GatewaySummary) { s.Protocol = "quic" },
		"invalid action":    func(s *GatewaySummary) { s.Action = "observe" },
		"invalid policy":    func(s *GatewaySummary) { s.PolicyLabel = "bad policy\n" },
		"ancient timestamp": func(s *GatewaySummary) { s.CollectedAt = time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			summary := validGatewaySummary()
			mutate(&summary)
			if err := summary.Validate(); err == nil {
				t.Fatal("invalid summary was accepted")
			}
		})
	}
}

func TestGatewayDestinationValidation(t *testing.T) {
	if err := ValidateGatewayDestination("chatgpt.com", "203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	for _, target := range [][2]string{
		{"chatgpt.com/path", ""},
		{"", "203.0.113.009"},
		{"", "not-an-ip"},
		{"", ""},
	} {
		if err := ValidateGatewayDestination(target[0], target[1]); err == nil {
			t.Errorf("invalid destination %q %q was accepted", target[0], target[1])
		}
	}
}

func TestGatewayBatchValidation(t *testing.T) {
	summary := validGatewaySummary()
	valid := GatewayBatch{
		SchemaVersion: GatewaySchemaVersion,
		BatchID:       "22222222-2222-4222-8222-222222222222",
		GatewayID:     "33333333-3333-4333-8333-333333333333",
		BatchHash:     strings.Repeat("a", 64),
		Signature:     "c2lnbmF0dXJl",
		Summaries:     []GatewaySummary{summary},
	}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	duplicate := valid
	duplicate.Summaries = append(duplicate.Summaries, summary)
	if err := duplicate.Validate(); err == nil {
		t.Fatal("duplicate summary ID was accepted")
	}
	empty := valid
	empty.Summaries = nil
	if err := empty.Validate(); err == nil {
		t.Fatal("empty batch was accepted")
	}
	tooMany := valid
	tooMany.Summaries = make([]GatewaySummary, MaxGatewaySummaries+1)
	if err := tooMany.Validate(); err == nil {
		t.Fatal("oversized batch was accepted")
	}
	badGateway := valid
	badGateway.GatewayID = "example-gateway"
	if err := badGateway.Validate(); err == nil {
		t.Fatal("non-UUID gateway ID was accepted")
	}
}
