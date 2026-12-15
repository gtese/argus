package store

import (
	"context"
	"testing"
	"time"
)

func TestCurrentFingerprintBundleUsesIssuedAtNotLateImportOrder(t *testing.T) {
	memory := NewMemoryStore()
	newer := FingerprintBundle{
		ID: "0190f5be-6c00-7000-8000-000000001001", Version: "2026.12.15.2",
		KeyID: "fp-key-02", Algorithm: "hmac-sha256-cdc-v1",
		IssuedAt:   time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC),
		ImportedAt: time.Date(2026, 12, 15, 12, 1, 0, 0, time.UTC),
		Digests:    []string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
	}
	older := FingerprintBundle{
		ID: "0190f5be-6c00-7000-8000-000000001002", Version: "2026.12.15.1",
		KeyID: "fp-key-01", Algorithm: "hmac-sha256-cdc-v1",
		IssuedAt:   time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC),
		ImportedAt: time.Date(2026, 12, 15, 12, 2, 0, 0, time.UTC),
		Digests:    []string{"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
	}
	if err := memory.SaveFingerprintBundle(context.Background(), newer); err != nil {
		t.Fatal(err)
	}
	if err := memory.SaveFingerprintBundle(context.Background(), older); err != nil {
		t.Fatal(err)
	}
	current, err := memory.CurrentFingerprintBundle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if current.Version != newer.Version || current.KeyID != newer.KeyID {
		t.Fatalf("current bundle = %+v, want newer issued bundle", current)
	}
}
