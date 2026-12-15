package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/gtese/argus/agent/internal/inventory"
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
