package networkpolicy

import (
	"net/netip"
	"testing"
	"time"
)

func testConfig(t *testing.T) Config {
	t.Helper()
	cfg, err := DefaultConfig()
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestClassifyApprovedNetworks(t *testing.T) {
	cfg := testConfig(t)
	cases := []struct {
		ip   string
		want Context
	}{
		{"172.16.50.135", ContextCorporate},
		{"172.16.10.42", ContextCorporate},
		{"192.168.9.20", ContextCorporate},
		{"10.1.1.8", ContextVPN},
		{"203.0.113.9", ContextExternal},
		{"127.0.0.1", ContextExternal},
	}
	for _, tc := range cases {
		if got := Classify([]netip.Addr{netip.MustParseAddr(tc.ip)}, cfg.CorporateCIDRs, cfg.VPNCIDRs); got != tc.want {
			t.Errorf("Classify(%s) = %s, want %s", tc.ip, got, tc.want)
		}
	}
}

func TestVPNTakesPrecedenceOverCorporateInterface(t *testing.T) {
	cfg := testConfig(t)
	got := Classify([]netip.Addr{
		netip.MustParseAddr("172.16.50.135"),
		netip.MustParseAddr("10.1.1.9"),
	}, cfg.CorporateCIDRs, cfg.VPNCIDRs)
	if got != ContextVPN {
		t.Fatalf("Classify() = %s, want vpn", got)
	}
}

func TestIntervalsAndExternalBackoff(t *testing.T) {
	cfg := testConfig(t)
	d := NewDetector(cfg)
	d.current.Store(ContextCorporate)
	got, retryMin, retryMax := d.Intervals(false)
	if got != 30*time.Second || retryMin != 5*time.Second || retryMax != time.Minute {
		t.Fatalf("corporate intervals = %v/%v/%v", got, retryMin, retryMax)
	}
	d.current.Store(ContextVPN)
	got, _, _ = d.Intervals(true)
	if got != 15*time.Second {
		t.Fatalf("vpn high interval = %v", got)
	}
	d.current.Store(ContextExternal)
	got, retryMin, retryMax = d.Intervals(true)
	if got != 5*time.Minute || retryMin != 5*time.Minute || retryMax != 30*time.Minute {
		t.Fatalf("external intervals = %v/%v/%v", got, retryMin, retryMax)
	}
}

func TestRefreshSignalsWakeOnlyOnChange(t *testing.T) {
	cfg := testConfig(t)
	d := NewDetector(cfg)
	d.current.Store(ContextExternal)
	current := []netip.Addr{netip.MustParseAddr("172.16.50.135")}
	d.addrs = func() ([]netip.Addr, error) { return current, nil }
	changed, err := d.refresh()
	if err != nil || !changed || d.Context() != ContextCorporate {
		t.Fatalf("refresh = %v, %v context=%s", changed, err, d.Context())
	}
	select {
	case <-d.Wake():
	default:
		t.Fatal("context change did not signal wake")
	}
	changed, err = d.refresh()
	if err != nil || changed {
		t.Fatalf("unchanged refresh = %v, %v", changed, err)
	}
	select {
	case <-d.Wake():
		t.Fatal("unchanged context signaled wake")
	default:
	}
	current = []netip.Addr{netip.MustParseAddr("10.1.1.10")}
	changed, err = d.refresh()
	if err != nil || !changed || d.Context() != ContextVPN {
		t.Fatalf("vpn refresh = %v, %v context=%s", changed, err, d.Context())
	}
}
