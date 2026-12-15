package content

import (
	"bytes"
	"testing"

	v1 "github.com/gtese/argus/contracts/v1"
)

func TestWgetVisibilityRequiresVerifiedGnuTLSAdapter(t *testing.T) {
	scanner, err := NewScanner(ScannerOptions{HMACKey: bytes.Repeat([]byte{0x42}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	collector := NewCollector(scanner, CollectorOptions{})
	collector.runtime = &probeRuntime{}
	if got := collector.VisibilityFor("/usr/bin/wget"); got != string(v1.VisibilityUnknown) {
		t.Fatalf("visibility without GnuTLS = %q, want unknown", got)
	}
	collector.runtime.gnutls = true
	if got := collector.VisibilityFor("/usr/bin/wget"); got != string(v1.VisibilityScanned) {
		t.Fatalf("visibility with GnuTLS = %q, want scanned", got)
	}
}
