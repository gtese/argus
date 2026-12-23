package behavior

import (
	"context"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

const (
	DefaultPollInterval      = 10 * time.Second
	DefaultMaxProcesses      = 2048
	DefaultMaxSockets        = 4096
	DefaultMaxFDScans        = 65536
	DefaultMaxQueue          = 8192
	DefaultMaxRecordsPerRun  = 2048
	DefaultMaxArgs           = 32
	DefaultMaxArgBytes       = 4096
	DefaultTransferMaxArgs   = 256
	DefaultTransferArgsBytes = 64 * 1024
	DefaultMaxFileBytes      = 256 * 1024
)

// Record is an event observed by the bounded fallback collector. The agent
// assigns event IDs, sequence numbers, host identity and clock trust when it
// places records into a signed batch.
type Record struct {
	ObservedAt time.Time
	Kind       v1.EventKind
	Actor      *v1.Actor
	Process    *v1.Process
	Flow       *v1.Flow
	Content    *v1.ContentEvidence
	Attributes map[string]string
}

// Coverage is attached to every batch so the platform never mistakes a
// degraded, read-only fallback for complete eBPF coverage.
type Coverage struct {
	Mode        string
	Degraded    bool
	Reasons     []string
	Diagnostics []string
	Dropped     uint64
	Processes   int
	Sockets     int
	CollectedAt time.Time
}

type Collector interface {
	Start(context.Context) error
	Collect(context.Context) ([]Record, Coverage, error)
}

func DefaultCoverage() Coverage {
	return Coverage{
		Mode:     "proc_authlog_fallback",
		Degraded: true,
		Reasons:  []string{"ebpf_tracepoint_collector_unavailable"},
	}
}
