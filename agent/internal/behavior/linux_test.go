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
	collector.coverage = Coverage{Mode: "ebpf_proc_authlog"}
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
	if !coverage.Degraded || coverage.Dropped != 1 {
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
	_, recovered, err := collector.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Degraded || recovered.Dropped != 1 {
		t.Fatalf("unchanged loss counters should recover while retaining total: %+v", recovered)
	}
}

func TestLinuxCollectorDefaultDrainHandlesHighVolumeSample(t *testing.T) {
	collector := NewLinuxCollector(LinuxOptions{})
	collector.coverage = Coverage{Mode: "ebpf_proc_authlog"}
	collector.started.Store(true)
	records := make([]Record, 500)
	for i := range records {
		records[i] = Record{
			Kind:  v1.EventKindNetworkConnect,
			Actor: &v1.Actor{UID: uint32(1000 + i), Username: "user"},
		}
	}
	collector.enqueue(records)

	got, coverage, err := collector.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(records) || coverage.Dropped != 0 || coverage.Degraded {
		t.Fatalf("len(records)=%d coverage=%+v, want all %d without overflow", len(got), coverage, len(records))
	}
}

func TestLinuxCollectorDrainsLargeBurstAcrossBoundedCollections(t *testing.T) {
	collector := NewLinuxCollector(LinuxOptions{})
	collector.coverage = Coverage{Mode: "ebpf_proc_authlog"}
	collector.started.Store(true)
	records := make([]Record, DefaultMaxRecordsPerRun+452)
	for i := range records {
		records[i] = Record{
			Kind:  v1.EventKindNetworkConnect,
			Actor: &v1.Actor{UID: uint32(1000 + i), Username: "user"},
		}
	}
	collector.enqueue(records)

	first, firstCoverage, err := collector.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	second, secondCoverage, err := collector.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != DefaultMaxRecordsPerRun || len(second) != 452 {
		t.Fatalf("drained lengths = %d + %d, want %d + 452", len(first), len(second), DefaultMaxRecordsPerRun)
	}
	if firstCoverage.Dropped != 0 || secondCoverage.Dropped != 0 ||
		firstCoverage.Degraded || secondCoverage.Degraded {
		t.Fatalf("queue dropped a buffered burst: first=%+v second=%+v", firstCoverage, secondCoverage)
	}
}

func TestInitializeCoverageAvoidsStartupFallbackFalseAlarm(t *testing.T) {
	collector := NewLinuxCollector(LinuxOptions{})
	collector.ebpfOn.Store(true)
	collector.initializeCoverage()
	collector.started.Store(true)
	_, coverage, err := collector.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if coverage.Degraded || coverage.Mode != "ebpf_proc_authlog" {
		t.Fatalf("coverage before first poll = %+v, want healthy eBPF mode", coverage)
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
