package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func TestPostgresAccountDirectoryAndDeleteDeviceIntegration(t *testing.T) {
	dsn := os.Getenv("ARGUS_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("ARGUS_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	repository, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	suffixBytes := make([]byte, 6)
	_, _ = rand.Read(suffixBytes)
	suffix := hex.EncodeToString(suffixBytes)
	now := time.Now().UTC().Truncate(time.Second)
	adminName := "argus_accounts_" + suffix
	if err := repository.EnsureLocalAdmin(ctx, LocalAdmin{
		Username: adminName, PasswordHash: "$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA",
	}); err != nil {
		t.Fatal(err)
	}
	enroll := func(deviceSuffix string, lastByte byte) (Device, string) {
		t.Helper()
		tokenHash := "account-token-" + deviceSuffix + "-" + suffix
		if err := repository.CreateEnrollmentToken(ctx, EnrollmentToken{
			TokenHash: tokenHash, Label: "account integration", CreatedBy: adminName, ExpiresAt: now.Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
		tail := fmt.Sprintf("%012x", now.UnixNano())[:12]
		deviceID := fmt.Sprintf("0190f5be-6c00-7000-8%03x-%s", lastByte, tail)
		device, err := repository.EnrollDevice(ctx, tokenHash, Device{
			ID: deviceID, Hostname: "accounts-" + deviceSuffix + ".tri.local", IP: "172.16.50.134",
			AgentVersion: "0.4.3", PublicKeyPEM: "test-key", CertificateFingerprint: "fingerprint", EnrolledAt: now,
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		return device, tokenHash
	}
	device, observedToken := enroll("observed", 1)
	tail := fmt.Sprintf("%012x", now.UnixNano())[:12]
	event := v1.Event{
		ID: "0190f5be-6c00-7011-8000-" + tail, SchemaVersion: v1.SchemaVersion,
		DeviceID: device.ID, Sequence: 1, CollectedAt: now, ClockTrust: v1.ClockTrustReliable,
		Kind: v1.EventKindProcessExec, Host: v1.Host{Hostname: device.Hostname, IP: device.IP},
		Actor:   &v1.Actor{UID: 1423602104, EUID: 1423602104, Username: "uid:1423602104"},
		Process: &v1.Process{PID: 42, PPID: 1, Executable: "/usr/bin/curl"},
	}
	hash, err := v1.ChainHash("", []v1.Event{event})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.AcceptBatch(ctx, device.ID, v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "account-batch-" + suffix, DeviceID: device.ID,
		BatchHash: hash, Signature: "test-signature", Events: []v1.Event{event},
	}, now); err != nil {
		t.Fatal(err)
	}
	accounts, err := repository.ListAccounts(ctx, AccountQuery{DeviceID: device.ID})
	if err != nil || len(accounts) != 1 ||
		accounts[0].Username != "uid:1423602104" || accounts[0].AccountSource != AccountSourceUnknown ||
		!accounts[0].FirstSeenAt.Equal(now) {
		t.Fatalf("initial accounts = %#v, %v", accounts, err)
	}
	resolvedAt := now.Add(5 * time.Minute)
	if err := repository.UpsertAccounts(ctx, device.ID, []*v1.Actor{{
		UID: 1423602104, EUID: 1423602104, Username: "linyiyao", AccountSource: AccountSourceAD,
	}}, resolvedAt); err != nil {
		t.Fatal(err)
	}
	adAccounts, err := repository.ListAccounts(ctx, AccountQuery{
		DeviceID: device.ID, Source: AccountSourceAD, Search: "uid:1423602104",
	})
	if err != nil || len(adAccounts) != 1 || adAccounts[0].Username != "linyiyao" ||
		!adAccounts[0].FirstSeenAt.Equal(now) || !adAccounts[0].LastSeenAt.Equal(resolvedAt) ||
		adAccounts[0].Hostname != device.Hostname {
		t.Fatalf("resolved accounts = %#v, %v", adAccounts, err)
	}
	if err := repository.DeleteDevice(ctx, device.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("DeleteDevice(observed) = %v, want ErrConflict", err)
	}
	if err := repository.DeleteUnobservedEnrollment(ctx, observedToken); !errors.Is(err, ErrConflict) {
		t.Fatalf("DeleteUnobservedEnrollment(observed) = %v, want ErrConflict", err)
	}

	unobserved, failedToken := enroll("failed", 2)
	if err := repository.DeleteUnobservedEnrollment(ctx, failedToken); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.GetDevice(ctx, unobserved.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted device lookup = %v", err)
	}
}
