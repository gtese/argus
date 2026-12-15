package behavior

import (
	"context"
	"path/filepath"
	"testing"

	v1 "github.com/gtese/argus/contracts/v1"
)

func TestLinuxCollectorQueueIsBoundedAndMarksOverflow(t *testing.T) {
	collector := NewLinuxCollector(LinuxOptions{
		ProcRoot:    filepath.Join(t.TempDir(), "missing-proc"),
		AuthLogPath: filepath.Join(t.TempDir(), "missing-secure"),
		PasswdPath:  filepath.Join(t.TempDir(), "missing-passwd"),
		MaxQueue:    2,
	})
	collector.started.Store(true)
	records := []Record{
		{Kind: v1.EventKindAuthFailure, Actor: &v1.Actor{Username: "one"}},
		{Kind: v1.EventKindAuthFailure, Actor: &v1.Actor{Username: "two"}},
		{Kind: v1.EventKindAuthFailure, Actor: &v1.Actor{Username: "three"}},
	}
	collector.enqueue(records)
	got, coverage, err := collector.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Actor.Username != "two" || got[1].Actor.Username != "three" {
		t.Fatalf("bounded queue returned %#v", got)
	}
	if coverage.Dropped != 1 {
		t.Fatalf("coverage.Dropped = %d, want 1", coverage.Dropped)
	}
	foundOverflow := false
	for _, reason := range coverage.Reasons {
		if reason == "event_buffer_overflow" {
			foundOverflow = true
		}
	}
	if !foundOverflow {
		t.Fatalf("coverage reasons = %#v, want overflow", coverage.Reasons)
	}
}

func TestLinuxCollectorFailsDegradedWithoutBlocking(t *testing.T) {
	collector := NewLinuxCollector(LinuxOptions{
		ProcRoot:    filepath.Join(t.TempDir(), "missing-proc"),
		AuthLogPath: filepath.Join(t.TempDir(), "missing-secure"),
		PasswdPath:  filepath.Join(t.TempDir(), "missing-passwd"),
	})
	records, coverage, err := collector.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce returned error: %v", err)
	}
	if len(records) != 0 || !coverage.Degraded {
		t.Fatalf("records=%#v coverage=%+v", records, coverage)
	}
	if coverage.Mode != "proc_authlog_fallback" {
		t.Fatalf("mode = %q", coverage.Mode)
	}
}
