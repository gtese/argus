package store

import (
	"testing"

	v1 "github.com/gtese/argus/contracts/v1"
)

func TestNormalizeRule(t *testing.T) {
	tests := []struct {
		kind, input, want string
		ok                bool
	}{
		{"ip", " 172.16.50.1 ", "172.16.50.1", true},
		{"cidr", "172.16.50.7/24", "172.16.50.0/24", true},
		{"domain", "*.OpenAI.COM.", "*.openai.com", true},
		{"domain", "bad_domain.com", "", false},
		{"url", "https://x.test", "", false},
	}
	for _, tc := range tests {
		got, err := NormalizeRule(tc.kind, tc.input)
		if (err == nil) != tc.ok || got != tc.want {
			t.Fatalf("NormalizeRule(%q,%q) = %q,%v; want %q,ok=%v", tc.kind, tc.input, got, err, tc.want, tc.ok)
		}
	}
}

func TestClassifyDestinationUsesIPOrDomainMatch(t *testing.T) {
	rules := []DestinationRule{
		{RuleType: "cidr", Value: "172.16.0.0/16"},
		{RuleType: "domain", Value: "*.openai.com"},
	}
	tests := []struct {
		name   string
		ip     string
		domain string
		want   string
	}{
		{"internal ip", "172.16.1.2", "outside.example", "internal"},
		{"domain match", "8.8.8.8", "API.OPENAI.COM", "internal"},
		{"unknown external", "1.1.1.1", "", "external"},
		{"wrong suffix", "1.1.1.1", "notopenai.com", "external"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyDestination(&v1.Flow{DestinationIP: tc.ip, Domain: tc.domain}, rules)
			if got != tc.want {
				t.Fatalf("ClassifyDestination() = %q, want %q", got, tc.want)
			}
		})
	}
}
