//go:build linux

package content

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestSSLWriteUprobeDetectsCurlUploadWithoutPersistingPlaintext(t *testing.T) {
	if os.Getenv("ARGUS_CONTENT_INTEGRATION") != "1" {
		t.Skip("requires Linux root/eBPF integration environment")
	}
	library := findOpenSSLLibrary()
	if library == "" {
		t.Fatal("OpenSSL library not found")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Fatalf("curl is required for integration test: %v", err)
	}
	scanner, err := NewScanner(ScannerOptions{HMACKey: bytes.Repeat([]byte{0x5a}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	collector := NewCollector(scanner, CollectorOptions{
		LibraryPath: library,
		Supported:   map[string]struct{}{"curl": {}},
		CaptureAll:  true,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := collector.Start(ctx); err != nil {
		t.Fatalf("start uprobe: %v", err)
	}
	defer collector.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 4096))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	const secret = "password=VerySecretValue123"
	payload := strings.Repeat("x", 16000) + secret
	command := exec.CommandContext(ctx, "curl", "--silent", "--show-error", "--insecure", "--fail",
		"--request", "POST", "--data-binary", payload, server.URL)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("curl upload failed: %v: %s", err, output)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		records, _, err := collector.Collect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, record := range records {
			if record.Kind == "content.match" && record.Content != nil && len(record.Content.RuleIDs) > 0 {
				encoded, _ := json.Marshal(record)
				if strings.Contains(string(encoded), "VerySecretValue123") {
					t.Fatalf("plaintext leaked in event: %s", encoded)
				}
				assertServerSafeContentEvent(t, record)
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	captured, snapshotDrops, unsupportedDrops, noMatchDrops, localDrops, noFlowDrops := collector.DebugCounts()
	t.Fatalf("no content.match observed; captured=%d snapshotDrops=%d unsupported=%d noMatch=%d local=%d noFlow=%d",
		captured, snapshotDrops, unsupportedDrops, noMatchDrops, localDrops, noFlowDrops)
}

func TestSSLWriteUprobeDetectsPythonUploadWithoutPersistingPlaintext(t *testing.T) {
	if os.Getenv("ARGUS_CONTENT_INTEGRATION") != "1" {
		t.Skip("requires Linux root/eBPF integration environment")
	}
	library := findOpenSSLLibrary()
	if library == "" {
		t.Fatal("OpenSSL library not found")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Fatalf("python3 is required for integration test: %v", err)
	}
	scanner, err := NewScanner(ScannerOptions{HMACKey: bytes.Repeat([]byte{0x6b}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	collector := NewCollector(scanner, CollectorOptions{
		LibraryPath: library,
		Supported:   map[string]struct{}{"python3": {}, "python3.6": {}, "platform-python3.6": {}},
		CaptureAll:  true,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := collector.Start(ctx); err != nil {
		t.Fatalf("start uprobe: %v", err)
	}
	defer collector.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 4096))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	script := `import ssl,sys,urllib.request
ctx=ssl._create_unverified_context()
req=urllib.request.Request(sys.argv[1],data=b"password=PythonSecretValue123",method="POST")
urllib.request.urlopen(req,context=ctx,timeout=3).read()`
	command := exec.CommandContext(ctx, "python3", "-c", script, server.URL)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("python upload failed: %v: %s", err, output)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		records, _, err := collector.Collect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, record := range records {
			if record.Kind == "content.match" && record.Content != nil && len(record.Content.RuleIDs) > 0 {
				encoded, _ := json.Marshal(record)
				if strings.Contains(string(encoded), "PythonSecretValue123") {
					t.Fatalf("plaintext leaked in event: %s", encoded)
				}
				assertServerSafeContentEvent(t, record)
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	captured, snapshotDrops, unsupportedDrops, noMatchDrops, localDrops, noFlowDrops := collector.DebugCounts()
	t.Fatalf("no Python content.match observed; captured=%d snapshotDrops=%d unsupported=%d noMatch=%d local=%d noFlow=%d",
		captured, snapshotDrops, unsupportedDrops, noMatchDrops, localDrops, noFlowDrops)
}

func TestEVPUprobeDetectsPlaintextBeforeEncryption(t *testing.T) {
	if os.Getenv("ARGUS_CONTENT_INTEGRATION") != "1" {
		t.Skip("requires Linux root/eBPF integration environment")
	}
	library := findOpenSSLLibrary()
	if library == "" {
		t.Fatal("OpenSSL library not found")
	}
	if findOpenSSLCryptoLibrary() == "" {
		t.Fatal("OpenSSL libcrypto not found")
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatalf("openssl is required for integration test: %v", err)
	}
	scanner, err := NewScanner(ScannerOptions{HMACKey: bytes.Repeat([]byte{0x73}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	collector := NewCollector(scanner, CollectorOptions{
		LibraryPath: library,
		Supported:   map[string]struct{}{"openssl": {}},
		CaptureAll:  true,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := collector.Start(ctx); err != nil {
		t.Fatalf("start EVP uprobe: %v", err)
	}
	defer collector.Close()
	const secret = "password=EvpPlaintextSecret123"
	command := exec.CommandContext(ctx, "openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-salt", "-pass", "pass:fixture")
	command.Stdin = strings.NewReader(strings.Repeat("x", 5000) + secret)
	if output, err := command.Output(); err != nil {
		t.Fatalf("openssl enc failed: %v: %s", err, output)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		records, _, err := collector.Collect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, record := range records {
			if record.Kind == "content.match" && record.Content != nil && len(record.Content.RuleIDs) > 0 {
				encoded, _ := json.Marshal(record)
				if strings.Contains(string(encoded), "EvpPlaintextSecret123") {
					t.Fatalf("plaintext leaked in event: %s", encoded)
				}
				assertServerSafeContentEvent(t, record)
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	captured, snapshotDrops, unsupportedDrops, noMatchDrops, localDrops, noFlowDrops := collector.DebugCounts()
	t.Fatalf("no EVP content.match observed; captured=%d snapshotDrops=%d unsupported=%d noMatch=%d local=%d noFlow=%d",
		captured, snapshotDrops, unsupportedDrops, noMatchDrops, localDrops, noFlowDrops)
}

func TestGnuTLSUprobeDetectsWgetUploadWithoutPersistingPlaintext(t *testing.T) {
	if os.Getenv("ARGUS_CONTENT_INTEGRATION") != "1" {
		t.Skip("requires Linux root/eBPF integration environment")
	}
	library := findGnuTLSLibrary()
	if library == "" {
		t.Fatal("GnuTLS library not found")
	}
	if _, err := exec.LookPath("wget"); err != nil {
		t.Fatalf("wget is required for integration test: %v", err)
	}
	scanner, err := NewScanner(ScannerOptions{HMACKey: bytes.Repeat([]byte{0x75}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	collector := NewCollector(scanner, CollectorOptions{
		GnuTLSLibraryPath: library,
		Supported:         map[string]struct{}{"wget": {}},
		CaptureAll:        true,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := collector.Start(ctx); err != nil {
		t.Fatalf("start GnuTLS uprobe: %v", err)
	}
	defer collector.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 4096))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	const secret = "WgetPlaintextSecret123"
	command := exec.CommandContext(ctx, "wget", "--quiet", "--no-check-certificate",
		"--post-data=password="+secret, "--output-document=/dev/null", server.URL)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("wget upload failed: %v: %s", err, output)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		records, _, err := collector.Collect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, record := range records {
			if record.Kind == "content.match" && record.Content != nil && len(record.Content.RuleIDs) > 0 {
				encoded, _ := json.Marshal(record)
				if strings.Contains(string(encoded), secret) {
					t.Fatalf("plaintext leaked in event: %s", encoded)
				}
				if record.Attributes["capture_source"] != "ebpf-uprobe-gnutls-record-send" {
					t.Fatalf("capture source = %q", record.Attributes["capture_source"])
				}
				assertServerSafeContentEvent(t, record)
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	captured, snapshotDrops, unsupportedDrops, noMatchDrops, localDrops, noFlowDrops := collector.DebugCounts()
	t.Fatalf("no wget content.match observed; captured=%d snapshotDrops=%d unsupported=%d noMatch=%d local=%d noFlow=%d",
		captured, snapshotDrops, unsupportedDrops, noMatchDrops, localDrops, noFlowDrops)
}

func assertServerSafeContentEvent(t *testing.T, record any) {
	t.Helper()
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	var event struct {
		Process struct {
			Args []string `json:"args"`
		} `json:"process"`
		Flow struct {
			DestinationIP string `json:"destination_ip"`
		} `json:"flow"`
		Attributes map[string]string `json:"attributes"`
	}
	if err := json.Unmarshal(encoded, &event); err != nil {
		t.Fatal(err)
	}
	if len(event.Process.Args) != 0 {
		t.Fatalf("content event retained argv: %s", encoded)
	}
	if event.Flow.DestinationIP == "" {
		t.Fatalf("content event has no valid flow: %s", encoded)
	}
	for key, value := range event.Attributes {
		_ = key
		if strings.ContainsAny(value, " _") {
			t.Fatalf("attribute %q=%q is outside the server evidence grammar", key, value)
		}
	}
}

func TestCaptureProgramStaysWithinLegacyBPFInstructionLimit(t *testing.T) {
	for _, tc := range []struct {
		name           string
		buffer, length int16
		source         uint32
	}{
		{"ssl", 104, 96, adapterSSLWrite},
		{"evp-update", 88, 72, adapterEVP},
		{"evp-cipher", 96, 88, adapterEVP},
		{"gnutls", 104, 96, adapterGnuTLS},
	} {
		spec := captureProgramSpec("argus_budget", 0, 0, tc.buffer, tc.length, tc.source)
		if len(spec.Instructions) > 4096 {
			t.Fatalf("%s program has %d instructions; legacy kernel limit is 4096", tc.name, len(spec.Instructions))
		}
	}
}
