package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestMemoryUserWhitelistCRUDAndNormalization(t *testing.T) {
	memory := NewMemoryStore()
	now := time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)
	entries, err := memory.ListUserWhitelist(context.Background())
	if err != nil || len(entries) != 0 {
		t.Fatalf("initial user whitelist = %#v, %v", entries, err)
	}
	for _, invalid := range []string{"", " tri-model-gw", "tri-model-gw ", "tri*model", "tri/model", "tri model", ".service", "账号"} {
		if _, err := memory.CreateUserWhitelist(context.Background(), UserWhitelistEntry{
			Username: invalid, Reason: "test", Enabled: true,
		}); err == nil {
			t.Errorf("username %q was accepted", invalid)
		}
	}
	created, err := memory.CreateUserWhitelist(context.Background(), UserWhitelistEntry{
		Username: "tri-model-gw", Label: " AI gateway ", Reason: " approved service ",
		Enabled: true, CreatedBy: "admin", CreatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.ID == "" || created.Label != "AI gateway" || created.Reason != "approved service" {
		t.Fatalf("created user whitelist = %#v", created)
	}
	if _, err := memory.CreateUserWhitelist(context.Background(), UserWhitelistEntry{
		Username: "TRI-MODEL-GW", Reason: "duplicate", Enabled: true,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("case-insensitive duplicate error = %v, want ErrConflict", err)
	}
	disabled, err := memory.CreateUserWhitelist(context.Background(), UserWhitelistEntry{
		Username: "disabled-user", Reason: "paused", Enabled: false, CreatedAt: now.Add(time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	entries, err = memory.ListUserWhitelist(context.Background())
	if err != nil || len(entries) != 2 {
		t.Fatalf("listed user whitelist = %#v, %v", entries, err)
	}
	set := UserWhitelistSet(entries)
	if !UserAlertSuppressed("Tri-Model-GW", set) || UserAlertSuppressed(disabled.Username, set) {
		t.Fatalf("user whitelist set semantics failed: %#v", set)
	}
	if _, err := memory.DeleteUserWhitelist(context.Background(), created.ID, "admin", " ", now); err == nil {
		t.Fatal("blank delete reason accepted")
	}
	deleted, err := memory.DeleteUserWhitelist(context.Background(), created.ID, "admin", " retired ", now)
	if err != nil || deleted.Entry.ID != created.ID || deleted.DeleteReason != "retired" {
		t.Fatalf("deleted user whitelist = %#v, %v", deleted, err)
	}
	if _, err := memory.DeleteUserWhitelist(context.Background(), created.ID, "admin", "again", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete error = %v, want ErrNotFound", err)
	}
}
