package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gtese/argus/agent/internal/behavior"
	"github.com/gtese/argus/agent/internal/inventory"
	v1 "github.com/gtese/argus/contracts/v1"
)

func testSnapshot() inventory.Snapshot {
	return inventory.Snapshot{
		Hostname:          "trivm135",
		IP:                "172.16.50.135",
		OSName:            "Rocky Linux 8.10",
		OSVersion:         "8.10",
		KernelVersion:     "4.18.0-test",
		UIDZeroAccounts:   []string{"root"},
		SudoMembers:       []string{"admin", "ops"},
		SudoersFiles:      2,
		SudoersDigest:     strings.Repeat("a", 64),
		Firewall:          inventory.FirewallSummary{ServiceActive: "active", Zone: "public", Services: []string{"ssh"}, RuleEngine: "firewalld"},
		Mounts:            []inventory.Mount{{Target: "/", FSType: "xfs"}},
		InstalledPackages: 650,
		AvailableUpdates:  3,
		UpdateCheck:       "ok",
		NTPSynchronized:   true,
	}
}

func TestBuildBatchSignsDecodedHashRatherThanASCIIDigest(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := BuildBatch(testSnapshot(), 1, "", RunOptions{
		DeviceID: "device-1", AgentVersion: "v", Interval: time.Minute, Key: key,
	})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := hex.DecodeString(batch.BatchHash)
	if err != nil || len(digest) != sha256.Size {
		t.Fatalf("invalid batch hash: %v", err)
	}
	signature, err := base64.StdEncoding.DecodeString(batch.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(&key.PublicKey, digest, signature) {
		t.Fatal("signature does not verify over decoded 32-byte batch hash")
	}
	asciiDigest := sha256.Sum256([]byte(batch.BatchHash))
	if ecdsa.VerifyASN1(&key.PublicKey, asciiDigest[:], signature) {
		t.Fatal("signature was computed over ASCII hex characters instead of the decoded hash")
	}
}

func TestBuildBatchReportsCertificateExpiryAndFirewallIntegrationFields(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := testSnapshot()
	snapshot.Firewall.RuleDigest = strings.Repeat("b", 64)
	snapshot.Firewall.ListenPorts = []string{"0.0.0.0:22"}
	batch, err := BuildBatch(snapshot, 1, "", RunOptions{
		DeviceID: "device-1", AgentVersion: "0.2.2",
		CertificateNotAfter: "2027-03-15T12:00:00Z",
		Interval:            time.Minute, Key: key,
	})
	if err != nil {
		t.Fatal(err)
	}
	var heartbeat, firewall map[string]string
	for _, event := range batch.Events {
		switch event.Kind {
		case v1.EventKindClientHeartbeat:
			heartbeat = event.Attributes
		case v1.EventKindInventoryFW:
			firewall = event.Attributes
		}
	}
	if heartbeat["certificate_not_after"] != "2027-03-15T12:00:00Z" {
		t.Fatalf("heartbeat certificate expiry = %q", heartbeat["certificate_not_after"])
	}
	if firewall["rule_digest"] != strings.Repeat("b", 64) || firewall["listen_ports"] != "0.0.0.0:22" {
		t.Fatalf("firewall integration fields = %#v", firewall)
	}
}

func TestBuildBatchPropagatesCSPRNGError(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	previous := randomReader
	randomReader = failingReader{}
	defer func() { randomReader = previous }()
	if _, err := BuildBatch(testSnapshot(), 1, "", RunOptions{
		DeviceID: "device-1", AgentVersion: "v", Interval: time.Minute, Key: key,
	}); err == nil || !strings.Contains(err.Error(), "randomness") {
		t.Fatalf("BuildBatch error = %v, want randomness error", err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, errors.New("entropy unavailable")
}

func TestBuildBatchCreatesValidSignedChainWithoutRestrictedPathData(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	batch, err := BuildBatch(testSnapshot(), 7, "", RunOptions{
		DeviceID:     "device-1",
		AgentVersion: "0.1.0",
		Interval:     time.Minute,
		Key:          key,
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := batch.Validate(); err != nil {
		t.Fatalf("batch invalid: %v", err)
	}
	if len(batch.Events) != 4 {
		t.Fatalf("event count = %d, want 4", len(batch.Events))
	}
	for i, event := range batch.Events {
		if event.Sequence != uint64(7+i) {
			t.Fatalf("event %d sequence = %d, want %d", i, event.Sequence, 7+i)
		}
		if event.ClockTrust != "reliable" {
			t.Fatalf("clock trust = %q", event.ClockTrust)
		}
		for key, value := range event.Attributes {
			for _, forbidden := range []string{"/eda/apps", "/eda/workspace", "/nas_cifs/pdk/"} {
				if strings.Contains(value, forbidden) {
					t.Fatalf("attribute %s contains restricted path: %q", key, value)
				}
			}
		}
	}
	if !VerifyBatchSignature(&key.PublicKey, batch) {
		t.Fatal("batch signature did not verify")
	}
	tampered := batch
	tampered.BatchHash = strings.Repeat("0", 64)
	if VerifyBatchSignature(&key.PublicKey, tampered) {
		t.Fatal("tampered batch signature verified")
	}
}

func TestBuildBatchCarriesOnlyMaskedContentEvidence(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	record := behavior.Record{
		ObservedAt: time.Now().UTC(),
		Kind:       v1.EventKindContentMatch,
		Actor:      &v1.Actor{UID: 1000, EUID: 1000, Username: "builder"},
		Process:    &v1.Process{PID: 42, Executable: "curl", Args: []string{"curl", "https://outside.example/upload"}},
		Content: &v1.ContentEvidence{
			Visibility: v1.ContentVisibilityScanned, RuleIDs: []string{"cred.password-assignment"},
			ContentType: "credential", MatchCount: 1, MaskedHash: "0123456789abcdef",
		},
	}
	batch, err := BuildBatchWithBehavior(testSnapshot(), []behavior.Record{record}, behavior.Coverage{Mode: "ebpf"}, 1, "", RunOptions{
		DeviceID: "device-1", AgentVersion: "v", Interval: time.Minute, Key: key,
	})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range batch.Events {
		if event.Kind == v1.EventKindContentMatch {
			found = true
			if event.Content == nil || event.Content.Visibility != v1.ContentVisibilityScanned ||
				event.Content.MatchCount != 1 || event.Content.MaskedHash != "0123456789abcdef" {
				t.Fatalf("unexpected content evidence: %#v", event.Content)
			}
		}
	}
	if !found {
		t.Fatal("content.match event missing")
	}
}

func TestBuildBatchMarksMissingNTPSyncUnreliable(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := testSnapshot()
	snapshot.NTPSynchronized = false
	batch, err := BuildBatch(snapshot, 1, "", RunOptions{
		DeviceID: "device-1", AgentVersion: "v", Interval: time.Minute, Key: key,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range batch.Events {
		if event.ClockTrust != "unreliable" {
			t.Fatalf("clock trust = %q, want unreliable", event.ClockTrust)
		}
	}
}

func TestBuildBatchReportsBoundedUpdateStateInHeartbeat(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	longError := "failed\nactivation\t" + strings.Repeat("x", 400)
	batch, err := BuildBatch(testSnapshot(), 1, "", RunOptions{
		DeviceID: "device-1", AgentVersion: "2.0.0", Interval: time.Minute, Key: key,
		Update: UpdateStatus{
			State: "rolled_back", PreviousVersion: "1.9.0", TargetVersion: "2.0.0",
			RollbackCount: 2, Error: longError,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var heartbeat *v1.Event
	for i := range batch.Events {
		if batch.Events[i].Kind == v1.EventKindClientHeartbeat {
			heartbeat = &batch.Events[i]
			break
		}
	}
	if heartbeat == nil {
		t.Fatal("heartbeat missing")
	}
	if heartbeat.Attributes["update_state"] != "rolled_back" ||
		heartbeat.Attributes["previous_version"] != "1.9.0" ||
		heartbeat.Attributes["update_target_version"] != "2.0.0" ||
		heartbeat.Attributes["rollback_count"] != "2" {
		t.Fatalf("update attributes = %#v", heartbeat.Attributes)
	}
	updateError := heartbeat.Attributes["update_error"]
	if len(updateError) > 256 || strings.ContainsAny(updateError, "\n\t\r") {
		t.Fatalf("unsafe update_error %q", updateError)
	}
}

func TestBuildBatchWithBehaviorRedactsAndMarksDegradedCoverage(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	records := []behavior.Record{
		{
			ObservedAt: time.Date(2026, 12, 15, 11, 59, 59, 0, time.UTC),
			Kind:       v1.EventKindProcessExec,
			Actor:      &v1.Actor{UID: 1000, Username: "alice"},
			Process: &v1.Process{
				PID: 42, PPID: 1, Executable: "/usr/bin/curl",
				Args: []string{"curl", "--token=never-store-this", "https://example.test"},
			},
		},
		{
			Kind: v1.EventKindNetworkConnect,
			Flow: &v1.Flow{
				DestinationIP: "203.0.113.5", DestinationPort: 443, Protocol: "tcp",
				Domain: "example.test", DomainSource: "argv_url", DomainVisibility: v1.VisibilityKnown,
			},
		},
	}
	coverage := behavior.Coverage{Mode: "proc_authlog_fallback", Degraded: true, Reasons: []string{"ebpf_unavailable"}}
	batch, err := BuildBatchWithBehavior(testSnapshot(), records, coverage, 1, "", RunOptions{
		DeviceID: "device-1", AgentVersion: "v", Interval: time.Minute, Key: key,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Events) != 7 {
		t.Fatalf("event count = %d, want 7", len(batch.Events))
	}
	foundDegraded, foundExec, foundNetwork := false, false, false
	for _, event := range batch.Events {
		switch event.Kind {
		case v1.EventKindClientDegraded:
			foundDegraded = true
		case v1.EventKindProcessExec:
			foundExec = true
			if event.Process == nil {
				t.Fatal("process missing")
			}
			for _, arg := range event.Process.Args {
				if strings.Contains(arg, "never-store-this") {
					t.Fatalf("secret leaked in event args: %#v", event.Process.Args)
				}
			}
		case v1.EventKindNetworkConnect:
			foundNetwork = true
		}
	}
	if !foundDegraded || !foundExec || !foundNetwork {
		t.Fatalf("missing event kinds: degraded=%v exec=%v network=%v", foundDegraded, foundExec, foundNetwork)
	}
	if err := batch.Validate(); err != nil {
		t.Fatalf("batch invalid: %v", err)
	}
	if !VerifyBatchSignature(&key.PublicKey, batch) {
		t.Fatal("batch signature did not verify")
	}
}

func TestBuildBatchKeepsExtendedTarArguments(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"/usr/bin/tar", "-C", "/data/project", "-cf", "-"}
	for index := 0; index < 40; index++ {
		args = append(args, "/data/project/rtl/file_"+strconv.Itoa(index)+".v")
	}
	records := []behavior.Record{{
		ObservedAt: time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC),
		Kind:       v1.EventKindProcessExec,
		Actor:      &v1.Actor{UID: 1423602134, Username: "wangzi", AccountSource: "ad"},
		Process:    &v1.Process{PID: 42, PPID: 1, Executable: "/usr/bin/tar", Args: args},
	}}
	batch, err := BuildBatchWithBehavior(testSnapshot(), records, behavior.Coverage{Mode: "ebpf_proc_authlog"}, 1, "", RunOptions{
		DeviceID: "device-1", AgentVersion: "0.5.9", Interval: time.Minute, Key: key,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range batch.Events {
		if event.Kind == v1.EventKindProcessExec {
			if event.Process == nil || len(event.Process.Args) != len(args) ||
				event.Process.Args[len(args)-1] != args[len(args)-1] {
				t.Fatalf("tar arguments were truncated: %#v", event.Process)
			}
			return
		}
	}
	t.Fatal("tar process.exec event missing")
}

func TestBuildBatchSuppressesUnchangedDegradedEventButKeepsHeartbeatStatus(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	coverage := behavior.Coverage{
		Mode: "ebpf_proc_authlog", Degraded: true,
		Reasons:     []string{"event_buffer_overflow"},
		Diagnostics: []string{"behavior_metrics:42"},
		Dropped:     2,
	}
	batch, err := BuildBatchWithBehavior(testSnapshot(), nil, coverage, 1, "", RunOptions{
		DeviceID: "device-1", AgentVersion: "v", Interval: time.Minute, Key: key,
		SuppressDegradedEvent: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range batch.Events {
		if event.Kind == v1.EventKindClientDegraded {
			t.Fatal("unchanged degraded state emitted a duplicate degraded event")
		}
		if event.Kind == v1.EventKindClientHeartbeat {
			if event.Attributes["behavior_degraded"] != "true" ||
				event.Attributes["behavior_reasons"] != "event_buffer_overflow" ||
				event.Attributes["behavior_diagnostics"] != "behavior_metrics:42" ||
				event.Attributes["behavior_dropped"] != "2" {
				t.Fatalf("heartbeat lost current health status: %#v", event.Attributes)
			}
			return
		}
	}
	t.Fatal("heartbeat event missing")
}

func TestBuildBatchIncludesFullHighVolumeBehaviorSample(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	records := make([]behavior.Record, behavior.DefaultMaxRecordsPerRun)
	for i := range records {
		records[i] = behavior.Record{
			ObservedAt: time.Date(2026, 12, 18, 6, 23, 4, i, time.UTC),
			Kind:       v1.EventKindNetworkConnect,
			Actor:      &v1.Actor{UID: 1000, Username: "engineer"},
			Process:    &v1.Process{PID: i + 1, Executable: "/usr/bin/curl"},
			Flow: &v1.Flow{
				DestinationIP: "203.0.113.9", DestinationPort: 443, Protocol: "tcp",
			},
		}
	}
	batch, err := BuildBatchWithBehavior(testSnapshot(), records, behavior.Coverage{Mode: "ebpf"}, 1, "", RunOptions{
		DeviceID: "device-1", AgentVersion: "v", Interval: time.Minute, Key: key,
	})
	if err != nil {
		t.Fatal(err)
	}
	behaviorEvents := 0
	for _, event := range batch.Events {
		if event.Kind == v1.EventKindNetworkConnect {
			behaviorEvents++
		}
	}
	if behaviorEvents != len(records) {
		t.Fatalf("behavior events = %d, want %d", behaviorEvents, len(records))
	}
}
