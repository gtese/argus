//go:build linux

package content

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func TestSSLWriteUprobeDetectsShortBodyWithExternalFlow(t *testing.T) {
	if os.Getenv("ARGUS_CONTENT_INTEGRATION") != "1" {
		t.Skip("requires Linux root/eBPF integration environment")
	}
	scanner, err := NewScanner(ScannerOptions{HMACKey: bytes.Repeat([]byte{0x7a}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	collector := NewCollector(scanner, CollectorOptions{
		LibraryPath: findOpenSSLLibrary(),
		Supported:   map[string]struct{}{"curl": {}},
		FlowResolver: func(int) *v1.Flow {
			return &v1.Flow{
				DestinationIP: "93.184.216.34", DestinationPort: 443, Protocol: "tcp",
				Domain: "example.com", DomainSource: "test", DomainVisibility: v1.VisibilityKnown,
			}
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := collector.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer collector.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	cmd := exec.CommandContext(ctx, "curl", "--silent", "--show-error", "--insecure", "--fail",
		"--request", "POST", "--data-binary", "password=ArgusSyntheticSecret2026", server.URL)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("curl upload failed: %v: %s", err, output)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		records, _, err := collector.Collect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, record := range records {
			if record.Kind == v1.EventKindContentMatch && record.Content != nil {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	captured, snap, unsupported, noMatch, local, noFlow := collector.DebugCounts()
	t.Fatalf("no match: captured=%d snapshot=%d unsupported=%d noMatch=%d local=%d noFlow=%d",
		captured, snap, unsupported, noMatch, local, noFlow)
}
