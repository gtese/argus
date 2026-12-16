package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestMemoryDeleteUnobservedEnrollmentOnlyRemovesFailedDevice(t *testing.T) {
	ctx := context.Background()
	memory := NewMemoryStore()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

	observedToken := "token-observed-enrollment"
	observed := accountTestDevice(t, memory, "000000000020", observedToken, "trivm134.tri.local", now)
	accountTestBatch(t, memory, observed, "trivm134.tri.local", "",
		"0190f5be-6c00-7001-8000-000000000020", 1, nil, now, now)
	if err := memory.DeleteUnobservedEnrollment(ctx, observedToken); !errors.Is(err, ErrConflict) {
		t.Fatalf("DeleteUnobservedEnrollment(observed) = %v, want ErrConflict", err)
	}
	if _, err := memory.GetDevice(ctx, observed); err != nil {
		t.Fatalf("observed device disappeared: %v", err)
	}

	failedToken := "token-failed-enrollment"
	failed := accountTestDevice(t, memory, "000000000021", failedToken, "trivm134.tri.local", now)
	if err := memory.DeleteUnobservedEnrollment(ctx, failedToken); err != nil {
		t.Fatalf("DeleteUnobservedEnrollment(unobserved) = %v", err)
	}
	if _, err := memory.GetDevice(ctx, failed); !errors.Is(err, ErrNotFound) {
		t.Fatalf("failed device lookup = %v, want ErrNotFound", err)
	}
	if memory.tokens[failedToken].DeviceID != nil {
		t.Fatal("failed device reference remained on the enrollment token")
	}
	if err := memory.DeleteUnobservedEnrollment(ctx, "unknown-token"); err != nil {
		t.Fatalf("unknown token cleanup = %v", err)
	}
}
