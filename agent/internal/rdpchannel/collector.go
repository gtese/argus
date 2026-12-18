package rdpchannel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gtese/argus/agent/internal/behavior"
	"github.com/gtese/argus/agent/internal/identity"
	v1 "github.com/gtese/argus/contracts/v1"
)

const (
	DefaultPollInterval   = 2 * time.Second
	DefaultMaxQueue       = 512
	DefaultMaxRecordsRun  = 128
	maxLogLineBytes       = 64 << 10
	maxLogBytesPerRun     = 1 << 20
	maxDescriptorsPerScan = 2048
	maxXRDPContextBytes   = 2 << 20
)

type Options struct {
	ProcRoot         string
	XRDPLogPath      string
	StatePath        string
	PollInterval     time.Duration
	StartAtEnd       bool
	Accounts         identity.Lookup
	Now              func() time.Time
	MaxQueue         int
	MaxRecordsPerRun int
}

type Collector struct {
	opts Options

	startOnce       sync.Once
	started         atomic.Bool
	dropped         atomic.Uint64
	reportedDropped uint64
	mu              sync.Mutex
	queue           []behavior.Record
	coverage        behavior.Coverage
	pollMu          sync.Mutex

	contextFileID string
	contextSize   int64
	contexts      map[int]SessionContext
}

func New(opts Options) *Collector {
	if opts.ProcRoot == "" {
		opts.ProcRoot = "/proc"
	}
	if opts.XRDPLogPath == "" {
		opts.XRDPLogPath = "/var/log/xrdp.log"
	}
	if opts.StatePath == "" {
		opts.StatePath = "/var/lib/argus-agent/rdp-channel-state.json"
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = DefaultPollInterval
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.MaxQueue <= 0 {
		opts.MaxQueue = DefaultMaxQueue
	}
	if opts.MaxRecordsPerRun <= 0 {
		opts.MaxRecordsPerRun = DefaultMaxRecordsRun
	}
	if opts.Accounts == nil {
		opts.Accounts = identity.NewResolver(identity.Options{})
	}
	return &Collector{
		opts: opts, contexts: make(map[int]SessionContext),
		coverage: behavior.Coverage{Mode: "rdp_chansrv_file", CollectedAt: opts.Now().UTC()},
	}
}

func (c *Collector) Start(ctx context.Context) error {
	c.startOnce.Do(func() {
		c.started.Store(true)
		go func() {
			c.sample(ctx)
			ticker := time.NewTicker(c.opts.PollInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					c.sample(ctx)
				}
			}
		}()
	})
	return nil
}

func (c *Collector) sample(ctx context.Context) {
	records, coverage, err := c.PollOnce(ctx)
	if err != nil {
		coverage = behavior.Coverage{
			Mode: "rdp_chansrv_file", Degraded: true,
			Reasons: []string{"rdp_collector_error"}, CollectedAt: c.opts.Now().UTC(),
		}
		records = nil
	}
	c.mu.Lock()
	c.coverage = coverage
	if len(records) > 0 {
		c.queue = append(c.queue, records...)
		if overflow := len(c.queue) - c.opts.MaxQueue; overflow > 0 {
			copy(c.queue, c.queue[overflow:])
			c.queue = c.queue[:c.opts.MaxQueue]
			c.dropped.Add(uint64(overflow))
		}
	}
	c.mu.Unlock()
}

func (c *Collector) Collect(ctx context.Context) ([]behavior.Record, behavior.Coverage, error) {
	if err := ctx.Err(); err != nil {
		return nil, behavior.Coverage{}, err
	}
	if !c.started.Load() {
		return c.PollOnce(ctx)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(c.queue)
	if n > c.opts.MaxRecordsPerRun {
		n = c.opts.MaxRecordsPerRun
	}
	records := append([]behavior.Record(nil), c.queue[:n]...)
	if n == len(c.queue) {
		c.queue = nil
	} else {
		c.queue = append([]behavior.Record(nil), c.queue[n:]...)
	}
	coverage := c.coverage
	coverage.Reasons = append([]string(nil), coverage.Reasons...)
	dropped := c.dropped.Load()
	if dropped > c.reportedDropped {
		addReason(&coverage.Reasons, "rdp_event_buffer_overflow")
		coverage.Degraded = true
	}
	c.reportedDropped = dropped
	coverage.Dropped = dropped
	return records, coverage, nil
}

func (c *Collector) PollOnce(ctx context.Context) ([]behavior.Record, behavior.Coverage, error) {
	if err := ctx.Err(); err != nil {
		return nil, behavior.Coverage{}, err
	}
	c.pollMu.Lock()
	defer c.pollMu.Unlock()
	now := c.opts.Now().UTC()
	coverage := behavior.Coverage{Mode: "rdp_chansrv_file", CollectedAt: now}
	state, err := loadState(c.opts.StatePath)
	if err != nil {
		coverage.Degraded = true
		addReason(&coverage.Reasons, "rdp_state_unavailable")
		return nil, coverage, nil
	}
	logs, err := discoverLogs(c.opts.ProcRoot, maxDescriptorsPerScan)
	if err != nil {
		coverage.Degraded = true
		addReason(&coverage.Reasons, "rdp_process_discovery_failed")
		return nil, coverage, nil
	}
	contexts, contextErr := c.loadContexts()
	if contextErr != nil && len(logs) > 0 {
		addReason(&coverage.Reasons, "rdp_session_context_unavailable")
	}
	firstScan := !state.Initialized
	changed := firstScan
	before := len(state.Files)
	pruneState(&state, now)
	if len(state.Files) != before {
		changed = true
	}
	var records []behavior.Record
	for _, log := range logs {
		cursor, exists := state.Files[log.Source.Key]
		if !exists {
			offset := int64(0)
			if firstScan && c.opts.StartAtEnd {
				offset = log.Size
			}
			cursor = fileCursor{
				Path: log.Source.Path, FileID: log.Source.FileID,
				Offset: offset, PID: log.Source.PID, UID: log.Source.UID, LastSeenAt: now,
			}
			state.Files[log.Source.Key] = cursor
			changed = true
			continue
		}
		if log.Size < cursor.Offset {
			cursor.Offset = 0
			changed = true
		}
		if cursor.PID != log.Source.PID || cursor.Path != log.Source.Path || cursor.UID != log.Source.UID {
			cursor.PID, cursor.Path, cursor.UID = log.Source.PID, log.Source.Path, log.Source.UID
			changed = true
		}
		if now.Sub(cursor.LastSeenAt) >= time.Hour {
			cursor.LastSeenAt = now
			changed = true
		}
		state.Files[log.Source.Key] = cursor
	}
	if firstScan {
		state.Initialized = true
	}
	if changed {
		if err := saveState(c.opts.StatePath, state); err != nil {
			coverage.Degraded = true
			addReason(&coverage.Reasons, "rdp_state_write_failed")
			return nil, coverage, nil
		}
	}

	for _, log := range logs {
		cursor := state.Files[log.Source.Key]
		if cursor.Offset >= log.Size {
			continue
		}
		fileRecords, consumed, reasons := c.readLog(log, cursor, contexts)
		for _, reason := range reasons {
			addReason(&coverage.Reasons, reason)
		}
		if len(reasons) > 0 && (contains(reasons, "rdp_log_read_failed") || contains(reasons, "rdp_log_identity_mismatch")) {
			coverage.Degraded = true
		}
		records = append(records, fileRecords...)
		if consumed > 0 {
			cursor.Offset += consumed
			cursor.LastSeenAt = now
			state.Files[log.Source.Key] = cursor
			changed = true
		}
	}
	if changed {
		if err := saveState(c.opts.StatePath, state); err != nil {
			coverage.Degraded = true
			addReason(&coverage.Reasons, "rdp_state_write_failed")
		}
	}
	c.mu.Lock()
	c.coverage = coverage
	c.mu.Unlock()
	return records, coverage, nil
}

func (c *Collector) loadContexts() (map[int]SessionContext, error) {
	info, err := os.Stat(c.opts.XRDPLogPath)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("xrdp session log unavailable")
	}
	identity, err := fileIdentity(info)
	if err != nil {
		return nil, err
	}
	if identity == c.contextFileID && info.Size() == c.contextSize && c.contexts != nil {
		return c.contexts, nil
	}
	file, err := os.Open(c.opts.XRDPLogPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	offset := info.Size() - maxXRDPContextBytes
	if offset < 0 {
		offset = 0
	}
	raw, err := io.ReadAll(io.LimitReader(io.NewSectionReader(file, offset, info.Size()-offset), maxXRDPContextBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxXRDPContextBytes {
		raw = raw[len(raw)-maxXRDPContextBytes:]
	}
	contexts := ParseXRDPContexts(raw)
	c.contextFileID, c.contextSize, c.contexts = identity, info.Size(), contexts
	return contexts, nil
}

func (c *Collector) readLog(log discoveredLog, cursor fileCursor, contexts map[int]SessionContext) ([]behavior.Record, int64, []string) {
	file, err := os.Open(log.Source.OpenPath)
	if err != nil {
		return nil, 0, []string{"rdp_log_read_failed"}
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, 0, []string{"rdp_log_read_failed"}
	}
	identity, err := fileIdentity(info)
	if err != nil || identity != cursor.FileID {
		return nil, 0, []string{"rdp_log_identity_mismatch"}
	}
	remaining := info.Size() - cursor.Offset
	if remaining <= 0 {
		return nil, 0, nil
	}
	if remaining > maxLogBytesPerRun {
		remaining = maxLogBytesPerRun
	}
	reader := bufio.NewReaderSize(io.NewSectionReader(file, cursor.Offset, remaining), maxLogLineBytes+1)
	consumed := int64(0)
	var records []behavior.Record
	var reasons []string
	for consumed < remaining {
		line, readErr := reader.ReadSlice('\n')
		if errors.Is(readErr, bufio.ErrBufferFull) {
			total := int64(len(line))
			for errors.Is(readErr, bufio.ErrBufferFull) {
				line, readErr = reader.ReadSlice('\n')
				total += int64(len(line))
				if total > maxLogLineBytes {
					break
				}
			}
			if errors.Is(readErr, io.EOF) {
				break
			}
			if readErr != nil && !errors.Is(readErr, bufio.ErrBufferFull) {
				reasons = append(reasons, "rdp_log_read_failed")
				break
			}
			if consumed+total > remaining {
				break
			}
			consumed += total
			if total > maxLogLineBytes {
				reasons = append(reasons, "rdp_log_line_oversized")
			}
			continue
		}
		if errors.Is(readErr, io.EOF) {
			// Keep an unterminated tail unread until xrdp finishes it.
			break
		}
		if readErr != nil {
			reasons = append(reasons, "rdp_log_read_failed")
			break
		}
		consumed += int64(len(line))
		transfer, relevant, parseErr := ParseTransferLine(string(line))
		if !relevant {
			continue
		}
		if parseErr != nil {
			reasons = append(reasons, "rdp_file_line_invalid")
			continue
		}
		if transfer.UID != log.Source.UID {
			reasons = append(reasons, "rdp_file_uid_mismatch")
			continue
		}
		if transfer.Direction != "S2C" {
			continue
		}
		records = append(records, c.transferRecord(log.Source, transfer, contexts[log.Source.Display]))
	}
	return records, consumed, reasons
}

func (c *Collector) transferRecord(source logSource, transfer FileTransfer, context SessionContext) behavior.Record {
	account := c.opts.Accounts.ResolveUID(transfer.UID)
	if account.Username == "" {
		account.Username = fmt.Sprintf("uid:%d", transfer.UID)
		account.Source = identity.SourceUnknown
	}
	sessionID := fmt.Sprintf("rdp-display-%d-pid-%d", source.Display, source.PID)
	if context.Username != "" && context.Username != account.Username {
		// Never attach an unrelated login's peer address to a file transfer.
		context = SessionContext{}
	}
	actor := &v1.Actor{
		UID: transfer.UID, EUID: transfer.UID, Username: account.Username,
		AccountSource: account.Source, SessionID: sessionID,
	}
	process := &v1.Process{
		PID: source.PID, Executable: source.Executable, Cgroup: source.Cgroup,
	}
	attributes := map[string]string{
		"session_id":              sessionID,
		"protocol":                "rdp",
		"audit_level":             "file_transfer_confirmed",
		"file_transfer_confirmed": "true",
		"transfer_process":        "xrdp-chansrv",
		"transfer_evidence":       "xrdp_chansrv_file_transfer_log",
		"transfer_direction":      "server_to_client",
		"file_name":               filepath.Base(transfer.Filename),
		"source_path":             transfer.Filename,
		"rdp_display":             fmt.Sprintf("%d", source.Display),
		"local_port":              "3389",
		"program_name":            "xrdp-chansrv",
		"account_source":          account.Source,
		"content_visibility":      string(v1.VisibilityUnsupported),
		"session_scope":           "confirmed_file_transfer_return",
		"observed_at":             transfer.Timestamp.UTC().Format(time.RFC3339Nano),
	}
	var flow *v1.Flow
	if context.RemoteIP != "" {
		if address, err := netip.ParseAddr(context.RemoteIP); err == nil {
			attributes["remote_ip"] = address.String()
			attributes["remote_port"] = fmt.Sprintf("%d", context.RemotePort)
			flow = &v1.Flow{
				DestinationIP: address.String(), DestinationPort: context.RemotePort,
				Protocol: "tcp", DomainVisibility: v1.VisibilityUnknown,
			}
		}
	}
	if context.ComputerName != "" {
		attributes["remote_computer"] = context.ComputerName
	}
	if context.Username != "" {
		attributes["session_username"] = context.Username
	}
	return behavior.Record{
		ObservedAt: transfer.Timestamp, Kind: v1.EventKindRemoteEgress,
		Actor: actor, Process: process, Flow: flow, Attributes: attributes,
	}
}

func addReason(reasons *[]string, value string) {
	for _, existing := range *reasons {
		if existing == value {
			return
		}
	}
	*reasons = append(*reasons, value)
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
