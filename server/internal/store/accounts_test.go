package store

import (
	"context"
	"errors"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func accountTestDevice(t *testing.T, memory *MemoryStore, suffix, tokenHash, hostname string, now time.Time) string {
	t.Helper()
	if err := memory.CreateEnrollmentToken(context.Background(), EnrollmentToken{
		TokenHash: tokenHash, Label: "test", CreatedBy: "admin", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	deviceID := "0190f5be-6c00-7000-8000-" + suffix
	if _, err := memory.EnrollDevice(context.Background(), tokenHash, Device{
		ID: deviceID, Hostname: hostname, IP: "172.16.50.135", AgentVersion: "0.4.3",
		PublicKeyPEM: "key", CertificateFingerprint: "fingerprint", EnrolledAt: now,
	}, now); err != nil {
		t.Fatal(err)
	}
	return deviceID
}

func accountTestBatch(t *testing.T, memory *MemoryStore, deviceID, hostname, prev, eventID string, sequence uint64, actor *v1.Actor, collectedAt, receivedAt time.Time) v1.Batch {
	t.Helper()
	event := v1.Event{
		ID: eventID, SchemaVersion: v1.SchemaVersion, DeviceID: deviceID,
		Sequence: sequence, CollectedAt: collectedAt, ClockTrust: v1.ClockTrustReliable,
		Kind: v1.EventKindProcessExec, Host: v1.Host{Hostname: hostname, IP: "172.16.50.135"},
		Actor:   actor,
		Process: &v1.Process{PID: 100, PPID: 1, Executable: "/usr/bin/curl"},
	}
	hash, err := v1.ChainHash(prev, []v1.Event{event})
	if err != nil {
		t.Fatal(err)
	}
	batch := v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: eventID + "-batch", DeviceID: deviceID,
		PrevChainHash: prev, BatchHash: hash, Signature: "signature", Events: []v1.Event{event},
	}
	if _, err := memory.AcceptBatch(context.Background(), deviceID, batch, receivedAt); err != nil {
		t.Fatal(err)
	}
	return batch
}

func TestMemoryAccountDirectoryTracksAndUpgradesAttribution(t *testing.T) {
	ctx := context.Background()
	memory := NewMemoryStore()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	deviceID := accountTestDevice(t, memory, "000000000001", "token-account-1", "trivm135.tri.local", now)

	first := accountTestBatch(t, memory, deviceID, "trivm135.tri.local", "", "0190f5be-6c00-7001-8000-000000000001", 1,
		&v1.Actor{UID: 1423602104, EUID: 1423602104, Username: "uid:1423602104"},
		now, now.Add(5*time.Second))
	second := accountTestBatch(t, memory, deviceID, "trivm135.tri.local", first.BatchHash, "0190f5be-6c00-7001-8000-000000000002", 2,
		&v1.Actor{UID: 1423602104, EUID: 1423602104, Username: "linyiyao", AccountSource: AccountSourceAD},
		now.Add(10*time.Second), now.Add(15*time.Second))
	third := accountTestBatch(t, memory, deviceID, "trivm135.tri.local", second.BatchHash, "0190f5be-6c00-7001-8000-000000000003", 3,
		&v1.Actor{UID: 1423602104, EUID: 1423602104, Username: "uid:1423602104"},
		now.Add(20*time.Second), now.Add(25*time.Second))
	accountTestBatch(t, memory, deviceID, "trivm135.tri.local", third.BatchHash, "0190f5be-6c00-7001-8000-000000000004", 4,
		&v1.Actor{UID: 0, EUID: 0, Username: "root", AccountSource: AccountSourceLocal},
		now.Add(10*time.Second), now.Add(15*time.Second))

	accounts, err := memory.ListAccounts(ctx, AccountQuery{DeviceID: deviceID})
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 2 {
		t.Fatalf("accounts = %#v", accounts)
	}
	var ad Account
	for _, account := range accounts {
		if account.UID == 1423602104 {
			ad = account
		}
	}
	if ad.Username != "linyiyao" || ad.AccountSource != AccountSourceAD ||
		ad.Hostname != "trivm135.tri.local" ||
		!ad.FirstSeenAt.Equal(now) || !ad.LastSeenAt.Equal(now.Add(20*time.Second)) {
		t.Fatalf("AD account = %#v", ad)
	}
	filtered, err := memory.ListAccounts(ctx, AccountQuery{Source: AccountSourceLocal, Search: "roo"})
	if err != nil || len(filtered) != 1 || filtered[0].UID != 0 {
		t.Fatalf("local search = %#v, %v", filtered, err)
	}
	byUID, err := memory.ListAccounts(ctx, AccountQuery{Search: "uid:1423602104"})
	if err != nil || len(byUID) != 1 || byUID[0].Username != "linyiyao" || byUID[0].AccountSource != AccountSourceAD {
		t.Fatalf("UID search = %#v, %v", byUID, err)
	}

	otherDevice := accountTestDevice(t, memory, "000000000002", "token-account-2", "trivm110.tri.local", now)
	if err := memory.UpsertAccounts(ctx, otherDevice, []*v1.Actor{{
		UID: 1423602104, Username: "linyiyao", AccountSource: AccountSourceAD,
	}}, now); err != nil {
		t.Fatal(err)
	}
	isolated, err := memory.ListAccounts(ctx, AccountQuery{DeviceID: otherDevice})
	if err != nil || len(isolated) != 1 || isolated[0].Hostname != "trivm110.tri.local" {
		t.Fatalf("isolated accounts = %#v, %v", isolated, err)
	}
}

func TestMemoryDeleteDeviceOnlyRemovesUnobservedEnrollment(t *testing.T) {
	ctx := context.Background()
	memory := NewMemoryStore()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	observed := accountTestDevice(t, memory, "000000000010", "token-delete-open", "trivm134.tri.local", now)
	accountTestBatch(t, memory, observed, "trivm134.tri.local", "", "0190f5be-6c00-7001-8000-000000000010", 1,
		&v1.Actor{UID: 0, Username: "root", AccountSource: AccountSourceLocal}, now, now)
	if err := memory.DeleteDevice(ctx, observed); !errors.Is(err, ErrConflict) {
		t.Fatalf("DeleteDevice(observed) = %v, want ErrConflict", err)
	}

	unobserved := accountTestDevice(t, memory, "000000000011", "token-delete-clean", "trivm134.tri.local", now)
	if err := memory.UpsertAccounts(ctx, unobserved, []*v1.Actor{{
		UID: 1000, Username: "stale", AccountSource: AccountSourceLocal,
	}}, now); err != nil {
		t.Fatal(err)
	}
	if err := memory.DeleteDevice(ctx, unobserved); err != nil {
		t.Fatal(err)
	}
	if _, err := memory.GetDevice(ctx, unobserved); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted device lookup = %v", err)
	}
	if accounts, _ := memory.ListAccounts(ctx, AccountQuery{DeviceID: unobserved}); len(accounts) != 0 {
		t.Fatalf("deleted device accounts = %#v", accounts)
	}
	if err := memory.DeleteDevice(ctx, unobserved); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second DeleteDevice = %v, want ErrNotFound", err)
	}
}
