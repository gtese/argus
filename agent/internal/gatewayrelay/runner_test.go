package gatewayrelay

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

const runnerGatewayID = "0190f5be-6c00-7000-8000-000000000020"

type recordingSender struct {
	mu             sync.Mutex
	batches        []v1.GatewayBatch
	failAfterStore bool
}

func (s *recordingSender) Send(_ context.Context, batch v1.GatewayBatch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batches = append(s.batches, batch)
	if s.failAfterStore {
		s.failAfterStore = false
		return errors.New("simulated lost acknowledgement")
	}
	return nil
}

func (s *recordingSender) snapshot() []v1.GatewayBatch {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]v1.GatewayBatch(nil), s.batches...)
}

func newRunnerForTest(t *testing.T, logs []Source, sender Sender, startAtBeginning bool) *Runner {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	return &Runner{
		GatewayID: runnerGatewayID, PrivateKey: key, Sources: logs,
		State: NewStore(t.TempDir()), Sender: sender,
		StartAtBeginning: startAtBeginning, Now: func() time.Time { return now },
	}
}

func squidLine(index int) string {
	return fmt.Sprintf("%d.123 10 172.16.50.135 TCP_TUNNEL/200 100 CONNECT host%d.example.com:443 - HIER_DIRECT/203.0.113.9 -",
		1765931523+index, index)
}

func writeLog(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
}

func appendLog(t *testing.T, path, content string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := file.WriteString(content)
	closeErr := file.Close()
	if writeErr != nil {
		t.Fatal(writeErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
}

func TestRunnerStartsAtEndThenSendsCompletedLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	writeLog(t, path, squidLine(1)+"\n")
	sender := &recordingSender{}
	runner := newRunnerForTest(t, []Source{{Name: "ai", Path: path, Policy: "squid-ai"}}, sender, false)
	if sent, err := runner.RunOnce(t.Context()); err != nil || sent != 0 {
		t.Fatalf("baseline RunOnce = %d, %v", sent, err)
	}
	appendLog(t, path, squidLine(2)+"\n")
	if sent, err := runner.RunOnce(t.Context()); err != nil || sent != 1 {
		t.Fatalf("append RunOnce = %d, %v", sent, err)
	}
	batches := sender.snapshot()
	if len(batches) != 1 || len(batches[0].Summaries) != 1 ||
		batches[0].Summaries[0].DestinationDomain != "host2.example.com" {
		t.Fatalf("sent batches = %#v", batches)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&runner.PrivateKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	publicPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}))
	if err := v1.VerifyBatchSignature(publicPEM, batches[0].BatchHash, batches[0].Signature); err != nil {
		t.Fatalf("relay signature did not verify with gateway public key: %v", err)
	}
	info, err := os.Stat(filepath.Join(runner.State.Dir, "relay-state.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state permissions = %v, err=%v", info.Mode().Perm(), err)
	}
}

func TestRunnerKeepsPendingBatchUntilAcknowledgement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	writeLog(t, path, squidLine(1)+"\n"+squidLine(2)+"\n")
	sender := &recordingSender{failAfterStore: true}
	runner := newRunnerForTest(t, []Source{{Name: "ai", Path: path, Policy: "squid-ai"}}, sender, true)
	if _, err := runner.RunOnce(t.Context()); err == nil {
		t.Fatal("expected simulated acknowledgement failure")
	}
	state, err := runner.State.Load()
	if err != nil {
		t.Fatal(err)
	}
	if state.Pending == nil || len(state.Pending.Batch.Summaries) != 2 {
		t.Fatalf("pending state = %#v", state)
	}
	if state.Files["ai"].Offset != 0 {
		t.Fatalf("unacknowledged offset committed at %d", state.Files["ai"].Offset)
	}
	if sent, err := runner.RunOnce(t.Context()); err != nil || sent != 2 {
		t.Fatalf("retry RunOnce = %d, %v", sent, err)
	}
	batches := sender.snapshot()
	if len(batches) != 2 || batches[0].BatchID != batches[1].BatchID ||
		batches[0].BatchHash != batches[1].BatchHash || batches[0].Signature != batches[1].Signature {
		t.Fatalf("retry did not resend the identical pending batch: %#v", batches)
	}
	state, err = runner.State.Load()
	if err != nil {
		t.Fatal(err)
	}
	if state.Pending != nil || state.LastChainHash != batches[1].BatchHash || state.Files["ai"].Offset == 0 {
		t.Fatalf("state was not promoted: %#v", state)
	}
}

func TestRunnerWaitsForPartialTailAndSkipsInvalidLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	writeLog(t, path, "malformed sentinel-secret\n"+squidLine(1))
	sender := &recordingSender{}
	runner := newRunnerForTest(t, []Source{{Name: "ai", Path: path, Policy: "squid-ai"}}, sender, true)
	if sent, err := runner.RunOnce(t.Context()); err != nil || sent != 0 {
		t.Fatalf("partial RunOnce = %d, %v", sent, err)
	}
	if len(sender.snapshot()) != 0 {
		t.Fatal("partial line was transmitted")
	}
	appendLog(t, path, "\n")
	if sent, err := runner.RunOnce(t.Context()); err != nil || sent != 1 {
		t.Fatalf("completed RunOnce = %d, %v", sent, err)
	}
	state, err := runner.State.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Gaps) == 0 {
		t.Fatal("invalid line did not create a visible coverage gap")
	}
	for _, gap := range state.Gaps {
		if gap.Reason == "sentinel-secret" {
			t.Fatal("raw invalid log content entered state")
		}
	}
}

func TestRunnerBoundsBatchAndContinuesWithoutLoss(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	var content string
	for index := 1; index <= 200; index++ {
		content += squidLine(index) + "\n"
	}
	writeLog(t, path, content)
	sender := &recordingSender{}
	runner := newRunnerForTest(t, []Source{{Name: "ai", Path: path, Policy: "squid-ai"}}, sender, true)
	if sent, err := runner.RunOnce(t.Context()); err != nil || sent != 128 {
		t.Fatalf("first RunOnce = %d, %v", sent, err)
	}
	if sent, err := runner.RunOnce(t.Context()); err != nil || sent != 72 {
		t.Fatalf("second RunOnce = %d, %v", sent, err)
	}
	seen := make(map[string]struct{})
	for _, batch := range sender.snapshot() {
		for _, summary := range batch.Summaries {
			seen[summary.ID] = struct{}{}
		}
	}
	if len(seen) != 200 {
		t.Fatalf("unique summaries = %d, want 200", len(seen))
	}
}

func TestRunnerRecordsTruncationAndRotationGaps(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	writeLog(t, path, squidLine(1)+"\n"+squidLine(2)+"\n")
	sender := &recordingSender{}
	runner := newRunnerForTest(t, []Source{{Name: "ai", Path: path, Policy: "squid-ai"}}, sender, true)
	if _, err := runner.RunOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Truncate the existing inode to a shorter line.
	writeLog(t, path, squidLine(2)+"\n")
	if sent, err := runner.RunOnce(t.Context()); err != nil || sent != 1 {
		t.Fatalf("truncate RunOnce = %d, %v", sent, err)
	}
	state, err := runner.State.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Gaps) == 0 || state.Gaps[len(state.Gaps)-1].Reason != "truncated" {
		t.Fatalf("truncation gap missing: %#v", state.Gaps)
	}
	// Replace the path with a new inode.
	replacement := filepath.Join(t.TempDir(), "replacement.log")
	writeLog(t, replacement, squidLine(3)+"\n")
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	if sent, err := runner.RunOnce(t.Context()); err != nil || sent != 1 {
		t.Fatalf("rotation RunOnce = %d, %v", sent, err)
	}
	state, err = runner.State.Load()
	if err != nil {
		t.Fatal(err)
	}
	if state.Gaps[len(state.Gaps)-1].Reason != "rotated_before_read" {
		t.Fatalf("rotation gap missing: %#v", state.Gaps)
	}
	last := sender.snapshot()[2]
	if last.PrevChainHash == "" || last.Summaries[0].DestinationDomain != "host3.example.com" {
		t.Fatalf("rotated batch = %#v", last)
	}
}

func TestRunnerDoesNotCorruptStateWhenLogIsUnavailable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.log")
	sender := &recordingSender{}
	runner := newRunnerForTest(t, []Source{{Name: "ai", Path: path, Policy: "squid-ai"}}, sender, true)
	if sent, err := runner.RunOnce(t.Context()); err != nil || sent != 0 {
		t.Fatalf("unavailable RunOnce = %d, %v", sent, err)
	}
	state, err := runner.State.Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := state.Files["ai"]; exists {
		t.Fatalf("unavailable log created a cursor: %#v", state.Files["ai"])
	}
	if len(state.Gaps) != 1 || state.Gaps[0].Reason != "log_unavailable" {
		t.Fatalf("unavailable gap = %#v", state.Gaps)
	}
	if sent, err := runner.RunOnce(t.Context()); err != nil || sent != 0 {
		t.Fatalf("second unavailable RunOnce = %d, %v", sent, err)
	}
	state, err = runner.State.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Gaps) != 1 {
		t.Fatalf("continuous unavailable gaps were duplicated: %#v", state.Gaps)
	}
}
