package v1

import (
	"strings"
	"testing"
	"time"
)

func validProcessEvent() Event {
	return Event{
		ID:            "0190f5be-6c00-7000-8000-000000000001",
		SchemaVersion: "1.0",
		DeviceID:      "0190f5be-6c00-7000-8000-000000000010",
		Sequence:      1,
		CollectedAt:   time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC),
		ClockTrust:    ClockTrustReliable,
		Kind:          EventKindProcessExec,
		Host:          Host{Hostname: "trivm135", IP: "172.16.50.135"},
		Actor:         &Actor{UID: 1000, EUID: 1000, Username: "linyiyao"},
		Process:       &Process{PID: 123, PPID: 1, Executable: "/usr/bin/curl", Args: []string{"curl", "https://example.com"}},
	}
}

func TestEventValidateAcceptsProcessExec(t *testing.T) {
	if err := validProcessEvent().Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestEventValidateRejectsUnknownKind(t *testing.T) {
	e := validProcessEvent()
	e.Kind = EventKind("unknown")
	err := e.Validate()
	if err == nil || !strings.Contains(err.Error(), "kind") {
		t.Fatalf("Validate() error = %v, want kind error", err)
	}
}

func TestEventValidateRequiresProcessForProcessEvent(t *testing.T) {
	e := validProcessEvent()
	e.Process = nil
	err := e.Validate()
	if err == nil || !strings.Contains(err.Error(), "process") {
		t.Fatalf("Validate() error = %v, want process error", err)
	}
}

func TestBatchValidateRejectsDuplicateEventIDs(t *testing.T) {
	e := validProcessEvent()
	b := Batch{SchemaVersion: "1.0", BatchID: "0190f5be-6c00-7000-8000-000000000020", Events: []Event{e, e}}
	err := b.Validate()
	if err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("Validate() error = %v, want duplicate error", err)
	}
}
