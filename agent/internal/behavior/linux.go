package behavior

import (
	"context"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gtese/argus/agent/internal/identity"
)

type LinuxOptions struct {
	ProcRoot         string
	AuthLogPath      string
	PasswdPath       string
	PollInterval     time.Duration
	ProxyIP          string
	LocalIP          string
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
	SessionFocused   bool
	SessionEgress    bool
	SessionSource    func(context.Context) ([]byte, error)
	Accounts         identity.Lookup
}

type LinuxCollector struct {
	opts            LinuxOptions
	accounts        identity.Lookup
	auth            *authTailer
	pollMu          sync.Mutex
	mu              sync.Mutex
	queue           []Record
	coverage        Coverage
	reportedDropped uint64

	processes       map[procKey]procInfo
	flows           map[flowKey]flowState
	recentFlows     map[int]recentFlow
	recentMu        sync.Mutex
	hints           *flowHintCache
	ebpfCh          chan ebpfObservation
	procInitialized bool
	netInitialized  bool

	startOnce         sync.Once
	started           atomic.Bool
	dropped           atomic.Uint64
	sampleDropped     atomic.Uint64
	connectUnresolved atomic.Uint64
	ebpfOn            atomic.Bool
	hintsOn           atomic.Bool
	startupMu         sync.Mutex
	startupReasons    []string

	sessionMu              sync.Mutex
	sessionStates          map[string]remoteSessionState
	sessionUsers           map[string]string
	sessionTransferHints   map[int]sessionTransferHint
	sessionTransferFiles   map[int][]transferFileMetadata
	transferProcessParents map[int]int
	pendingProxyMu         sync.Mutex
	pendingProxy           map[flowHintKey]pendingProxyRecord
	pendingTCPMu           sync.Mutex
	pendingTCP             map[tcpConfirmKey]pendingTCPRecord
	confirmedTCP           map[tcpConfirmKey]time.Time
}

type pendingProxyRecord struct {
	Record   Record
	Socket   socketInfo
	Deadline time.Time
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
	if opts.Accounts == nil {
		opts.Accounts = identity.NewLocalResolver(identity.Options{
			PasswdPath: opts.PasswdPath,
			Now:        opts.Now,
		})
	}
	collector := &LinuxCollector{
		opts:                   opts,
		accounts:               opts.Accounts,
		auth:                   newAuthTailer(opts.AuthLogPath, opts.ReadExistingAuth),
		coverage:               DefaultCoverage(),
		processes:              make(map[procKey]procInfo),
		flows:                  make(map[flowKey]flowState),
		recentFlows:            make(map[int]recentFlow),
		hints:                  newFlowHintCache(DefaultMaxFlowHints, 10*time.Minute),
		ebpfCh:                 make(chan ebpfObservation, opts.MaxQueue),
		sessionTransferFiles:   make(map[int][]transferFileMetadata),
		transferProcessParents: make(map[int]int),
	}
	collector.hints.onHint = collector.observeProxyDomainHint
	collector.coverage.CollectedAt = opts.Now().UTC()
	return collector
}

// Start launches the bounded polling loop. Collection failures never return an
// error into the event pipeline; they are reported through Coverage instead.
func (c *LinuxCollector) Start(ctx context.Context) error {
	c.startOnce.Do(func() {
		var closers []io.Closer
		if closer, err := startEBPF(ctx, c.ebpfCh); err != nil {
			fmt.Fprintf(os.Stderr, "argus-agent: eBPF collector unavailable: %v\n", err)
			c.addStartupReason("ebpf_tracepoint_collector_unavailable")
		} else {
			closers = append(closers, closer)
			c.ebpfOn.Store(true)
		}
		if closer, err := startPacketSniffer(ctx, c.hints, c.opts.LocalIP); err != nil {
			c.addStartupReason("packet_domain_hint_unavailable")
		} else {
			closers = append(closers, closer)
			c.hintsOn.Store(true)
		}
		if len(closers) > 0 {
			go func() {
				<-ctx.Done()
				for _, closer := range closers {
					_ = closer.Close()
				}
			}()
		}
		c.initializeCoverage()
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
		case observation := <-c.ebpfCh:
			c.handleEBPF(observation)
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
		c.dropped.Add(uint64(overflow))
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
	totalDropped := c.dropped.Load() + c.sampleDropped.Load()
	if totalDropped > c.reportedDropped {
		if c.dropped.Load() > 0 {
			addReason(&coverage.Reasons, "event_buffer_overflow")
		}
		if c.sampleDropped.Load() > 0 {
			addReason(&coverage.Reasons, "record_limit_truncated")
		}
		coverage.Degraded = true
	}
	c.reportedDropped = totalDropped
	coverage.Dropped = totalDropped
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
	if c.ebpfOn.Load() {
		coverage = Coverage{Mode: "ebpf_proc_authlog", Degraded: false}
	}
	c.startupMu.Lock()
	for _, reason := range c.startupReasons {
		addReason(&coverage.Reasons, reason)
		coverage.Degraded = true
	}
	c.startupMu.Unlock()
	coverage.CollectedAt = now

	procRecords, procCount, procReasons := c.pollProcesses(ctx, now)
	coverage.Processes = procCount
	for _, reason := range procReasons {
		addReason(&coverage.Reasons, reason)
		coverage.Degraded = true
	}
	netRecords, socketCount, netReasons := c.pollNetwork(ctx, now)
	coverage.Sockets = socketCount
	for _, reason := range netReasons {
		addReason(&coverage.Reasons, reason)
		coverage.Degraded = true
	}
	if len(netReasons) > 0 {
		addReason(&coverage.Reasons, "proc_net_partial")
		coverage.Degraded = true
	}
	deferredProxyRecords := c.flushExpiredProxyDomains(now)
	c.pruneTCPConfirmations(now)
	if len(deferredProxyRecords) > 0 {
		netRecords = append(netRecords, deferredProxyRecords...)
		addDiagnostic(&coverage.Diagnostics, fmt.Sprintf("proxy_domain_unresolved:%d", len(deferredProxyRecords)))
	}

	var authRecords []Record
	if raw, err := c.auth.poll(now); err != nil {
		addReason(&coverage.Reasons, "auth_log_unavailable")
		coverage.Degraded = true
	} else {
		authRecords = raw
		c.resolveAuthRecords(authRecords)
		if c.auth.truncated {
			addReason(&coverage.Reasons, "auth_log_line_truncated")
			coverage.Degraded = true
			c.auth.truncated = false
		}
	}
	c.updateSessionUsers(authRecords)
	var remoteRecords []Record
	if c.opts.SessionEgress {
		var reasons []string
		remoteRecords, reasons = c.pollRemoteSessions(ctx, now, authRecords)
		for _, reason := range reasons {
			addReason(&coverage.Reasons, reason)
			coverage.Degraded = true
		}
	}
	coverage.Dropped = c.dropped.Load() + c.sampleDropped.Load()
	if unresolved := c.connectUnresolved.Load(); unresolved > 0 {
		addDiagnostic(&coverage.Diagnostics, fmt.Sprintf("ebpf_connect_unresolved:%d", unresolved))
	}
	records := make([]Record, 0, len(procRecords)+len(netRecords)+len(authRecords)+len(remoteRecords))
	records = append(records, procRecords...)
	records = append(records, netRecords...)
	records = append(records, authRecords...)
	records = append(records, remoteRecords...)
	if c.opts.SessionFocused {
		records = filterSessionFocused(records)
	}
	if len(records) > c.opts.MaxRecordsPerRun {
		discarded := len(records) - c.opts.MaxRecordsPerRun
		records = records[len(records)-c.opts.MaxRecordsPerRun:]
		addReason(&coverage.Reasons, "record_limit_truncated")
		coverage.Degraded = true
		c.sampleDropped.Add(uint64(discarded))
		coverage.Dropped = c.dropped.Load() + c.sampleDropped.Load()
	}

	c.mu.Lock()
	c.coverage = cloneCoverage(coverage)
	c.mu.Unlock()
	return records, coverage, nil
}

func (c *LinuxCollector) addStartupReason(reason string) {
	c.startupMu.Lock()
	defer c.startupMu.Unlock()
	addReason(&c.startupReasons, reason)
}

func (c *LinuxCollector) initializeCoverage() {
	coverage := DefaultCoverage()
	if c.ebpfOn.Load() {
		coverage = Coverage{Mode: "ebpf_proc_authlog"}
	}
	c.startupMu.Lock()
	for _, reason := range c.startupReasons {
		addReason(&coverage.Reasons, reason)
		coverage.Degraded = true
	}
	c.startupMu.Unlock()
	coverage.CollectedAt = c.opts.Now().UTC()
	c.mu.Lock()
	c.coverage = coverage
	c.mu.Unlock()
}

func usernameFor(users map[uint32]string, uid uint32) string {
	if name := users[uid]; name != "" {
		return name
	}
	return fmt.Sprintf("uid:%d", uid)
}

func addReason(reasons *[]string, reason string) {
	for _, existing := range *reasons {
		if existing == reason {
			return
		}
	}
	*reasons = append(*reasons, reason)
}

func addDiagnostic(diagnostics *[]string, value string) {
	for _, existing := range *diagnostics {
		if existing == value {
			return
		}
	}
	*diagnostics = append(*diagnostics, value)
}

func cloneCoverage(value Coverage) Coverage {
	value.Reasons = append([]string(nil), value.Reasons...)
	value.Diagnostics = append([]string(nil), value.Diagnostics...)
	return value
}

func (c *LinuxCollector) String() string {
	return fmt.Sprintf("linux-behavior(proc=%s,auth=%s)", c.opts.ProcRoot, c.opts.AuthLogPath)
}

var _ Collector = (*LinuxCollector)(nil)
