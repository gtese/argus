package behavior

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

type LinuxOptions struct {
	ProcRoot         string
	AuthLogPath      string
	PasswdPath       string
	PollInterval     time.Duration
	ProxyIP          string
	ReadExistingAuth bool
	EmitInitial      bool
	MaxProcesses     int
	MaxSockets       int
	MaxFDScans       int
	MaxQueue         int
	MaxRecordsPerRun int
	MaxArgs          int
	MaxArgBytes      int
	Now              func() time.Time
}

type LinuxCollector struct {
	opts     LinuxOptions
	users    map[uint32]string
	auth     *authTailer
	pollMu   sync.Mutex
	mu       sync.Mutex
	queue    []Record
	coverage Coverage

	processes       map[procKey]procInfo
	flows           map[flowKey]flowState
	procInitialized bool
	netInitialized  bool

	startOnce sync.Once
	started   atomic.Bool
	dropped   atomic.Uint64
}

func NewLinuxCollector(opts LinuxOptions) *LinuxCollector {
	if opts.ProcRoot == "" {
		opts.ProcRoot = "/proc"
	}
	if opts.AuthLogPath == "" {
		opts.AuthLogPath = "/var/log/secure"
	}
	if opts.PasswdPath == "" {
		opts.PasswdPath = "/etc/passwd"
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = DefaultPollInterval
	}
	if opts.MaxProcesses <= 0 {
		opts.MaxProcesses = DefaultMaxProcesses
	}
	if opts.MaxSockets <= 0 {
		opts.MaxSockets = DefaultMaxSockets
	}
	if opts.MaxFDScans <= 0 {
		opts.MaxFDScans = DefaultMaxFDScans
	}
	if opts.MaxQueue <= 0 {
		opts.MaxQueue = DefaultMaxQueue
	}
	if opts.MaxRecordsPerRun <= 0 {
		opts.MaxRecordsPerRun = DefaultMaxRecordsPerRun
	}
	if opts.MaxArgs <= 0 {
		opts.MaxArgs = DefaultMaxArgs
	}
	if opts.MaxArgBytes <= 0 {
		opts.MaxArgBytes = DefaultMaxArgBytes
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	collector := &LinuxCollector{
		opts:      opts,
		users:     loadUsers(opts.PasswdPath),
		auth:      newAuthTailer(opts.AuthLogPath, opts.ReadExistingAuth),
		coverage:  DefaultCoverage(),
		processes: make(map[procKey]procInfo),
		flows:     make(map[flowKey]flowState),
	}
	collector.coverage.CollectedAt = opts.Now().UTC()
	return collector
}

// Start launches the bounded polling loop. Collection failures never return an
// error into the event pipeline; they are reported through Coverage instead.
func (c *LinuxCollector) Start(ctx context.Context) error {
	c.startOnce.Do(func() {
		c.started.Store(true)
		go c.loop(ctx)
	})
	return nil
}

func (c *LinuxCollector) loop(ctx context.Context) {
	c.sampleAndQueue(ctx)
	ticker := time.NewTicker(c.opts.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.sampleAndQueue(ctx)
		}
	}
}

func (c *LinuxCollector) sampleAndQueue(ctx context.Context) {
	records, _, err := c.PollOnce(ctx)
	if err != nil || len(records) == 0 {
		return
	}
	c.enqueue(records)
}

func (c *LinuxCollector) enqueue(records []Record) {
	if len(records) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.queue = append(c.queue, records...)
	if overflow := len(c.queue) - c.opts.MaxQueue; overflow > 0 {
		copy(c.queue, c.queue[overflow:])
		c.queue = c.queue[:c.opts.MaxQueue]
		c.coverage.Dropped += uint64(overflow)
		c.dropped.Add(uint64(overflow))
		addReason(&c.coverage.Reasons, "event_buffer_overflow")
	}
}

// Collect returns at most MaxRecordsPerRun records. In continuous mode it
// drains the bounded queue filled by Start; in one-shot mode it performs one
// non-blocking sample.
func (c *LinuxCollector) Collect(ctx context.Context) ([]Record, Coverage, error) {
	if err := ctx.Err(); err != nil {
		return nil, Coverage{}, err
	}
	if !c.started.Load() {
		records, coverage, err := c.PollOnce(ctx)
		return records, coverage, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(c.queue)
	if n > c.opts.MaxRecordsPerRun {
		n = c.opts.MaxRecordsPerRun
	}
	records := append([]Record(nil), c.queue[:n]...)
	if n == len(c.queue) {
		c.queue = nil
	} else {
		c.queue = append([]Record(nil), c.queue[n:]...)
	}
	coverage := cloneCoverage(c.coverage)
	if c.dropped.Load() > 0 {
		addReason(&coverage.Reasons, "event_buffer_overflow")
	}
	return records, coverage, nil
}

// PollOnce performs one deterministic bounded sample. It is exported for
// tests and one-shot diagnostics.
func (c *LinuxCollector) PollOnce(ctx context.Context) ([]Record, Coverage, error) {
	if err := ctx.Err(); err != nil {
		return nil, Coverage{}, err
	}
	c.pollMu.Lock()
	defer c.pollMu.Unlock()
	now := c.opts.Now().UTC()
	coverage := DefaultCoverage()
	coverage.CollectedAt = now

	procRecords, procCount, procReasons := c.pollProcesses(ctx, now)
	coverage.Processes = procCount
	for _, reason := range procReasons {
		addReason(&coverage.Reasons, reason)
	}
	netRecords, socketCount, netUnavailable := c.pollNetwork(ctx, now)
	coverage.Sockets = socketCount
	if len(netUnavailable) > 0 {
		addReason(&coverage.Reasons, "proc_net_partial")
	}

	var authRecords []Record
	if raw, err := c.auth.poll(now); err != nil {
		addReason(&coverage.Reasons, "auth_log_unavailable")
	} else {
		authRecords = raw
	}
	coverage.Dropped = c.dropped.Load()
	records := make([]Record, 0, len(procRecords)+len(netRecords)+len(authRecords))
	records = append(records, procRecords...)
	records = append(records, netRecords...)
	records = append(records, authRecords...)
	if len(records) > c.opts.MaxRecordsPerRun {
		records = records[len(records)-c.opts.MaxRecordsPerRun:]
		addReason(&coverage.Reasons, "record_limit_truncated")
	}

	c.mu.Lock()
	c.coverage = cloneCoverage(coverage)
	c.mu.Unlock()
	return records, coverage, nil
}

func addReason(reasons *[]string, reason string) {
	for _, existing := range *reasons {
		if existing == reason {
			return
		}
	}
	*reasons = append(*reasons, reason)
}

func cloneCoverage(value Coverage) Coverage {
	value.Reasons = append([]string(nil), value.Reasons...)
	return value
}

func (c *LinuxCollector) String() string {
	return fmt.Sprintf("linux-behavior(proc=%s,auth=%s)", c.opts.ProcRoot, c.opts.AuthLogPath)
}

var _ Collector = (*LinuxCollector)(nil)
