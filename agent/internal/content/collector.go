package content

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gtese/argus/agent/internal/behavior"
	"github.com/gtese/argus/agent/internal/identity"
	v1 "github.com/gtese/argus/contracts/v1"
)

const (
	DefaultMaxQueue     = 256
	DefaultCaptureQueue = 4096
	DefaultDedupeTTL    = 5 * time.Minute
	DefaultMaxSeen      = 8192
	DefaultMaxCmdline   = 64 * 1024
)

var defaultSupportedTools = map[string]struct{}{
	"curl": {}, "python": {}, "python3": {}, "python3.6": {},
	"platform-python3.6": {}, "python3.11": {}, "python3.12": {}, "openssl": {},
	"ssh": {}, "scp": {}, "sftp": {}, "rsync": {}, "wget": {},
}

var sslWriteTools = map[string]struct{}{
	"curl": {}, "wget": {}, "git": {}, "python": {}, "python3": {},
	"python3.6": {}, "platform-python3.6": {}, "python3.11": {}, "python3.12": {},
}

var evpTransportTools = map[string]struct{}{
	"ssh": {}, "scp": {}, "sftp": {}, "rsync": {}, "git": {}, "openssl": {},
}

var verifiedSSLWriteTools = map[string]struct{}{
	"curl": {}, "python": {}, "python3": {}, "python3.6": {}, "platform-python3.6": {},
	"python3.11": {}, "python3.12": {},
}

var verifiedEVPTools = map[string]struct{}{
	"openssl": {}, "ssh": {}, "scp": {}, "sftp": {}, "rsync": {},
}

var gnutlsTransportTools = map[string]struct{}{
	"wget": {},
}

var verifiedGnuTLSTools = map[string]struct{}{
	"wget": {},
}

type CollectorOptions struct {
	LibraryPath       string
	GnuTLSLibraryPath string
	Supported         map[string]struct{}
	ProxyIP           string
	CaptureAll        bool
	MaxQueue          int
	MaxSeen           int
	DedupeTTL         time.Duration
	Now               func() time.Time
	FlowResolver      func(pid int) *v1.Flow
	Accounts          identity.Lookup
}

type Collector struct {
	scanner         atomic.Pointer[Scanner]
	options         CollectorOptions
	events          chan captureEvent
	mu              sync.Mutex
	readyMu         sync.Mutex
	ready           []behavior.Record
	readyDropped    atomic.Uint64
	runtime         *probeRuntime
	started         bool
	startErr        error
	seen            map[string]time.Time
	now             func() time.Time
	captured        atomic.Uint64
	dropSnapshot    atomic.Uint64
	dropUnsupported atomic.Uint64
	dropNoMatch     atomic.Uint64
	dropLocal       atomic.Uint64
	dropNoFlow      atomic.Uint64
	truncated       atomic.Uint64
	reportedLost    atomic.Uint64
	reportedSnap    atomic.Uint64
	reportedReady   atomic.Uint64
	maxCallBytes    atomic.Uint64
	launchMu        sync.Mutex
	launchers       map[int]launcherState
	observe         func(captureEvent)
}

type launcherState struct {
	tool  string
	bytes int
}

func NewCollector(scanner *Scanner, options CollectorOptions) *Collector {
	if options.MaxQueue <= 0 {
		options.MaxQueue = DefaultMaxQueue
	}
	if options.MaxSeen <= 0 {
		options.MaxSeen = DefaultMaxSeen
	}
	if options.DedupeTTL <= 0 {
		options.DedupeTTL = DefaultDedupeTTL
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Accounts == nil {
		options.Accounts = identity.NewLocalResolver(identity.Options{
			PasswdPath: "/etc/passwd",
			Now:        options.Now,
		})
	}
	if options.Supported == nil {
		options.Supported = defaultSupportedTools
	}
	collector := &Collector{
		options: options, events: make(chan captureEvent, max(options.MaxQueue, DefaultCaptureQueue)),
		seen: make(map[string]time.Time), now: options.Now, launchers: make(map[int]launcherState),
	}
	collector.scanner.Store(scanner)
	return collector
}

// SetScanner atomically swaps the active rule/fingerprint scanner. Existing
// streams are intentionally discarded with the old scanner so EOF/tail state
// cannot mix versions.
func (c *Collector) SetScanner(scanner *Scanner) {
	if scanner != nil {
		old := c.scanner.Swap(scanner)
		if old != nil {
			old.Reset()
		}
	}
}

func (c *Collector) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.started {
		return nil
	}
	c.started = true
	if c.scanner.Load() == nil {
		c.startErr = errors.New("content scanner is not configured")
		return c.startErr
	}
	library := c.options.LibraryPath
	if library == "" {
		library = findOpenSSLLibrary()
	}
	gnutlsLibrary := c.options.GnuTLSLibraryPath
	if gnutlsLibrary == "" {
		gnutlsLibrary = findGnuTLSLibrary()
	}
	runtime, err := startSSLWriteProbe(
		ctx,
		library,
		gnutlsLibrary,
		intersectTools(c.options.Supported, sslWriteTools),
		intersectTools(c.options.Supported, evpTransportTools),
		intersectTools(c.options.Supported, gnutlsTransportTools),
		c.events,
	)
	if err != nil {
		c.startErr = err
		return err
	}
	c.runtime = runtime
	go c.consumeEvents(ctx)
	return nil
}

func (c *Collector) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.runtime == nil {
		return nil
	}
	err := c.runtime.Close()
	c.runtime = nil
	return err
}

func (c *Collector) Collect(ctx context.Context) ([]behavior.Record, behavior.Coverage, error) {
	if err := ctx.Err(); err != nil {
		return nil, behavior.Coverage{}, err
	}
	c.mu.Lock()
	startErr := c.startErr
	c.mu.Unlock()
	coverage := behavior.Coverage{Mode: "content_unavailable", CollectedAt: c.now().UTC()}
	if startErr != nil {
		coverage.Mode = "content_unavailable"
		coverage.Degraded = true
		coverage.Reasons = []string{"probe_unavailable"}
		return nil, coverage, nil
	}
	c.mu.Lock()
	lost := uint64(0)
	if c.runtime != nil {
		lost = c.runtime.lost.Load() + c.runtime.queueDropped.Load()
		modes := make([]string, 0, 3)
		if c.runtime.ssl {
			modes = append(modes, "content_uprobe_ssl_write")
		}
		if c.runtime.evp {
			modes = append(modes, "content_uprobe_evp")
		}
		if c.runtime.gnutls {
			modes = append(modes, "content_uprobe_gnutls")
		}
		if len(modes) > 0 {
			coverage.Mode = strings.Join(modes, "+")
		}
	}
	c.mu.Unlock()
	captured, snapshotDropped, unsupportedDropped, noMatchDropped, localDropped, noFlowDropped := c.DebugCounts()
	if lost > c.reportedLost.Swap(lost) {
		coverage.Reasons = append(coverage.Reasons, "perf_lost_samples")
		coverage.Degraded = true
	}
	if snapshotDropped > c.reportedSnap.Swap(snapshotDropped) {
		coverage.Reasons = append(coverage.Reasons, "process_snapshot_dropped")
		coverage.Degraded = true
	}
	if truncated := c.truncated.Load(); truncated > 0 {
		coverage.Diagnostics = append(coverage.Diagnostics, fmt.Sprintf("write_truncated:%d", truncated))
	}
	for _, item := range []struct {
		count  uint64
		reason string
	}{
		{unsupportedDropped, "unsupported_process_dropped"},
		{localDropped, "internal_destination_dropped"},
		{noFlowDropped, "flow_unresolved_dropped"},
		{noMatchDropped, "scanned_no_match"},
	} {
		if item.count > 0 {
			coverage.Diagnostics = append(coverage.Diagnostics, fmt.Sprintf("%s:%d", item.reason, item.count))
		}
	}
	if captured > 0 {
		coverage.Diagnostics = append(coverage.Diagnostics, fmt.Sprintf("captured:%d", captured))
	}
	readyDropped := c.readyDropped.Load()
	if readyDropped > c.reportedReady.Swap(readyDropped) {
		coverage.Reasons = append(coverage.Reasons, "result_queue_dropped")
		coverage.Degraded = true
	}
	coverage.Dropped = lost + snapshotDropped + readyDropped
	c.readyMu.Lock()
	defer c.readyMu.Unlock()
	n := len(c.ready)
	if n > 32 {
		n = 32
	}
	records := append([]behavior.Record(nil), c.ready[:n]...)
	if n == len(c.ready) {
		c.ready = nil
	} else {
		c.ready = append([]behavior.Record(nil), c.ready[n:]...)
	}
	return records, coverage, nil
}

// consumeEvents enriches plaintext captures while their processes still exist.
// Waiting until the next upload would lose short-lived tools such as curl.
func (c *Collector) consumeEvents(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case event := <-c.events:
			c.captured.Add(1)
			if c.observe != nil {
				c.observe(event)
			}
			for current := c.maxCallBytes.Load(); uint64(event.TotalLength) > current; current = c.maxCallBytes.Load() {
				if c.maxCallBytes.CompareAndSwap(current, uint64(event.TotalLength)) {
					break
				}
			}
			record, ok := c.processCapture(event)
			if !ok {
				continue
			}
			c.readyMu.Lock()
			if len(c.ready) >= c.options.MaxQueue {
				copy(c.ready, c.ready[1:])
				c.ready = c.ready[:len(c.ready)-1]
				c.readyDropped.Add(1)
			}
			c.ready = append(c.ready, record)
			c.readyMu.Unlock()
		}
	}
}

func (c *Collector) CaptureCount() uint64 { return c.captured.Load() }

// MaxCapturedLength reports the largest plaintext-call length observed by the
// active probe. It is metadata only and never includes captured bytes.
func (c *Collector) MaxCapturedLength() uint64 { return c.maxCallBytes.Load() }

// VisibilityFor describes whether plaintext for a process can be observed by
// the active, verified adapters. It is an annotation for behavior events; it
// never asserts that content was scanned when a probe failed to load.
func (c *Collector) VisibilityFor(executable string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.startErr != nil || c.runtime == nil {
		return string(v1.VisibilityUnknown)
	}
	tool := filepath.Base(executable)
	if _, ok := gnutlsTransportTools[tool]; ok {
		if _, verified := verifiedGnuTLSTools[tool]; verified && c.runtime.gnutls {
			return string(v1.VisibilityScanned)
		}
		return string(v1.VisibilityUnknown)
	}
	if _, ok := sslWriteTools[tool]; ok {
		if _, verified := verifiedSSLWriteTools[tool]; verified && c.runtime.ssl {
			return string(v1.VisibilityScanned)
		}
		return string(v1.VisibilityUnknown)
	}
	if _, ok := evpTransportTools[tool]; ok {
		if _, verified := verifiedEVPTools[tool]; verified && c.runtime.evp {
			return string(v1.VisibilityScanned)
		}
		return string(v1.VisibilityUnknown)
	}
	return string(v1.VisibilityUnsupported)
}

func (c *Collector) DebugCounts() (captured, snapshotDrops, unsupportedDrops, noMatchDrops, localDrops, noFlowDrops uint64) {
	return c.captured.Load(), c.dropSnapshot.Load(), c.dropUnsupported.Load(), c.dropNoMatch.Load(), c.dropLocal.Load(), c.dropNoFlow.Load()
}

func (c *Collector) processCapture(event captureEvent) (behavior.Record, bool) {
	defer zeroBytes(event.Data)
	if event.PID <= 0 || len(event.Data) == 0 {
		return behavior.Record{}, false
	}
	launcher := c.inferLauncher(event.PID, event.Data)
	snapshot, ok := snapshotProcess(event.PID, c.options.Accounts)
	if !ok {
		if event.Comm == "" {
			c.dropSnapshot.Add(1)
			return behavior.Record{}, false
		}
		snapshot = processSnapshot{
			Actor:   resolvedActor(event.UID, event.UID, c.options.Accounts),
			Process: v1.Process{Executable: event.Comm},
		}
	}
	if filepath.Base(snapshot.Process.Executable) == "ssh" && launcher != "" {
		// OpenSSH performs the cipher work in its ssh process even when the
		// initiating command was scp, sftp, rsync or git. Preserve that user
		// action without retaining any captured bytes.
		snapshot.Process.Executable = "/usr/bin/" + launcher
	}
	if _, supported := c.options.Supported[filepath.Base(snapshot.Process.Executable)]; !supported {
		c.dropUnsupported.Add(1)
		return behavior.Record{}, false
	}
	if event.TotalLength > sampleMaxCapture {
		c.truncated.Add(1)
	}
	flow := snapshotFlow(event.PID, snapshot.Process.Args, c.options.ProxyIP)
	if flow == nil && c.options.FlowResolver != nil {
		flow = c.options.FlowResolver(event.PID)
	}
	if flow == nil && c.options.CaptureAll {
		flow = &v1.Flow{
			DestinationIP: "0.0.0.0", Protocol: "tcp", Domain: "test-fixture.invalid",
			DomainSource: "integration_fixture", DomainVisibility: v1.VisibilityKnown,
		}
	}
	if flow == nil {
		c.dropNoFlow.Add(1)
		return behavior.Record{}, false
	}
	if !c.options.CaptureAll {
		if flow.ViaProxy {
			if flow.Domain == "" || internalDomain(flow.Domain) {
				c.dropLocal.Add(1)
				return behavior.Record{}, false
			}
		} else if destinationIsLocal(flow.DestinationIP) {
			c.dropLocal.Add(1)
			return behavior.Record{}, false
		}
	}
	scanner := c.scanner.Load()
	if scanner == nil {
		return behavior.Record{}, false
	}
	streamID := fmt.Sprintf("%d:%08x", event.PID, event.StreamKey)
	findings := scanner.Scan(streamID, event.Data)
	if event.TotalLength > 0 && event.TotalLength <= sampleMaxCapture &&
		event.Offset+uint32(len(event.Data)) >= event.TotalLength {
		findings = mergeFindings(append(findings, scanner.CandidateTailFindings(streamID)...))
	}
	if len(findings) == 0 {
		c.dropNoMatch.Add(1)
		return behavior.Record{}, false
	}
	now := c.now().UTC()
	ruleIDs := make([]string, 0, len(findings))
	class := ""
	count := 0
	for _, finding := range findings {
		key := strconv.Itoa(event.PID) + "|" + finding.RuleID + "|" + finding.MaskedHash
		if c.isDuplicate(key, now) {
			continue
		}
		ruleIDs = append(ruleIDs, finding.RuleID)
		class = higherPriorityClass(class, finding.Class)
		count += finding.Count
	}
	if len(ruleIDs) == 0 {
		return behavior.Record{}, false
	}
	process := snapshot.Process
	process.Args = nil
	process.WorkDir = ""
	flowCopy := *flow
	if flowCopy.DomainVisibility == "" {
		flowCopy.DomainVisibility = v1.VisibilityUnknown
	}
	return behavior.Record{
		ObservedAt: now,
		Kind:       v1.EventKindContentMatch,
		Actor:      &snapshot.Actor,
		Process:    &process,
		Flow:       &flowCopy,
		Content: &v1.ContentEvidence{
			Visibility:  v1.ContentVisibilityScanned,
			RuleIDs:     ruleIDs,
			ContentType: class,
			MatchCount:  count,
			MaskedHash:  scanner.maskedDigest(event.Data),
		},
		Attributes: map[string]string{
			"capture_source": "ebpf-uprobe-" + event.adapter(),
			"tool":           filepath.Base(snapshot.Process.Executable),
		},
	}, true
}

func (c *Collector) inferLauncher(pid int, data []byte) string {
	c.launchMu.Lock()
	defer c.launchMu.Unlock()
	state, exists := c.launchers[pid]
	if !exists && len(c.launchers) >= 1024 {
		for existing := range c.launchers {
			delete(c.launchers, existing)
			break
		}
	}
	if state.tool != "" || state.bytes >= 8192 {
		return state.tool
	}
	state.bytes += len(data)
	lower := bytes.ToLower(data)
	switch {
	case bytes.Contains(lower, []byte("scp -t")) || bytes.Contains(lower, []byte("scp -f")):
		state.tool = "scp"
	case bytes.Contains(lower, []byte("sftp")) &&
		(bytes.Contains(lower, []byte("subsystem")) || bytes.Contains(lower, []byte("sftp-server"))):
		state.tool = "sftp"
	case bytes.Contains(lower, []byte("rsync --server")):
		state.tool = "rsync"
	case bytes.Contains(lower, []byte("git-upload-pack")) || bytes.Contains(lower, []byte("git-receive-pack")):
		state.tool = "git"
	}
	c.launchers[pid] = state
	return state.tool
}

func destinationIsLocal(value string) bool {
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return false
	}
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast()
}

func internalDomain(domain string) bool {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	return domain == "localhost" || strings.HasSuffix(domain, ".local") || strings.HasSuffix(domain, ".tri.local")
}

func (c *Collector) isDuplicate(key string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if seenAt, ok := c.seen[key]; ok && now.Sub(seenAt) <= c.options.DedupeTTL {
		return true
	}
	c.seen[key] = now
	if len(c.seen) > c.options.MaxSeen {
		var oldestKey string
		var oldest time.Time
		for candidate, seenAt := range c.seen {
			if oldest.IsZero() || seenAt.Before(oldest) {
				oldestKey, oldest = candidate, seenAt
			}
		}
		delete(c.seen, oldestKey)
	}
	return false
}

func zeroBytes(data []byte) {
	for i := range data {
		data[i] = 0
	}
}

func higherPriorityClass(current, candidate string) string {
	priority := map[string]int{"source_code": 1, "chip_rd": 2, "fingerprint": 3, "credential": 4, "private_key": 5}
	if priority[candidate] > priority[current] {
		return candidate
	}
	return current
}

func findOpenSSLLibrary() string {
	candidates := []string{
		"/lib64/libssl.so.1.1", "/usr/lib64/libssl.so.1.1",
		"/usr/lib64/libssl.so.3", "/lib/x86_64-linux-gnu/libssl.so.3",
		"/usr/lib/x86_64-linux-gnu/libssl.so.3",
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			return candidate
		}
	}
	return ""
}

func findOpenSSLCryptoLibrary() string {
	candidates := []string{
		"/lib64/libcrypto.so.1.1", "/usr/lib64/libcrypto.so.1.1",
		"/usr/lib64/libcrypto.so.3", "/lib/x86_64-linux-gnu/libcrypto.so.3",
		"/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			return candidate
		}
	}
	return ""
}

func findGnuTLSLibrary() string {
	candidates := []string{
		"/lib64/libgnutls.so.30", "/usr/lib64/libgnutls.so.30",
		"/lib/x86_64-linux-gnu/libgnutls.so.30",
		"/usr/lib/x86_64-linux-gnu/libgnutls.so.30",
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			return candidate
		}
	}
	return ""
}

func intersectTools(supported, allowed map[string]struct{}) map[string]struct{} {
	out := make(map[string]struct{})
	for name := range supported {
		if _, ok := allowed[name]; ok {
			out[name] = struct{}{}
		}
	}
	return out
}

type processSnapshot struct {
	Actor   v1.Actor
	Process v1.Process
}

func snapshotProcess(pid int, accounts identity.Lookup) (processSnapshot, bool) {
	root := "/proc/" + strconv.Itoa(pid)
	exe, err := os.Readlink(root + "/exe")
	if err != nil {
		return processSnapshot{}, false
	}
	rawCmd, err := os.ReadFile(root + "/cmdline")
	if err != nil || len(rawCmd) > DefaultMaxCmdline {
		rawCmd = nil
	}
	args := make([]string, 0, 16)
	for _, arg := range strings.Split(string(rawCmd), "\x00") {
		if arg == "" {
			continue
		}
		args = append(args, arg)
		if len(args) == 32 {
			break
		}
	}
	if len(args) == 0 {
		args = []string{exe}
	}
	uid, euid, ppid := readProcIdentity(root + "/status")
	executable := exe
	// scp, sftp, rsync and Git perform SSH transport in an ssh child
	// process. Attribute the plaintext event to the initiating tool while
	// keeping the captured process PID for correlation.
	if filepath.Base(exe) == "ssh" && ppid > 0 {
		if parentExe, linkErr := os.Readlink("/proc/" + strconv.Itoa(ppid) + "/exe"); linkErr == nil {
			switch filepath.Base(parentExe) {
			case "scp", "sftp", "rsync", "git":
				executable = parentExe
			}
		}
	}
	workDir, _ := os.Readlink(root + "/cwd")
	return processSnapshot{
		Actor: resolvedActor(uid, euid, accounts),
		Process: v1.Process{
			PID: pid, PPID: ppid, Executable: executable, Args: args, WorkDir: workDir,
		},
	}, true
}

func readProcIdentity(path string) (uid, euid uint32, ppid int) {
	file, err := os.Open(path)
	if err != nil {
		return 0, 0, 0
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				u, _ := strconv.ParseUint(fields[1], 10, 32)
				e, _ := strconv.ParseUint(fields[2], 10, 32)
				uid, euid = uint32(u), uint32(e)
			}
		}
		if strings.HasPrefix(line, "PPid:") {
			fields := strings.Fields(line)
			if len(fields) == 2 {
				ppid, _ = strconv.Atoi(fields[1])
			}
		}
	}
	return uid, euid, ppid
}

func resolvedActor(uid, euid uint32, accounts identity.Lookup) v1.Actor {
	actor := v1.Actor{
		UID: uid, EUID: euid,
		Username:      "uid:" + strconv.FormatUint(uint64(uid), 10),
		AccountSource: identity.SourceUnknown,
	}
	if accounts == nil {
		return actor
	}
	account := accounts.ResolveUID(uid)
	if account.Username != "" {
		actor.Username = account.Username
	}
	if account.Source != "" {
		actor.AccountSource = account.Source
	}
	return actor
}

func snapshotFlow(pid int, args []string, proxyIP string) *v1.Flow {
	domain := domainFromArgs(args)
	remoteIP, remotePort, localIP, localPort, ok := firstRemoteSocket(pid)
	if !ok && domain == "" {
		return nil
	}
	visibility := v1.VisibilityUnknown
	if domain != "" {
		visibility = v1.VisibilityKnown
	}
	flow := &v1.Flow{
		SourceIP: localIP, SourcePort: localPort, DestinationIP: remoteIP,
		DestinationPort: remotePort, Protocol: "tcp", Domain: domain,
		DomainSource: domainSource(domain), DomainVisibility: visibility,
		ViaProxy: proxyIP != "" && remoteIP == proxyIP,
	}
	if flow.DestinationIP == "" {
		flow.DestinationIP = "0.0.0.0"
	}
	return flow
}

func domainFromArgs(args []string) string {
	for _, arg := range args {
		lower := strings.ToLower(arg)
		if strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://") {
			host := lower
			if i := strings.Index(host, "://"); i >= 0 {
				host = host[i+3:]
			}
			if i := strings.IndexAny(host, "/?#"); i >= 0 {
				host = host[:i]
			}
			if i := strings.LastIndex(host, "@"); i >= 0 {
				host = host[i+1:]
			}
			if i := strings.Index(host, ":"); i >= 0 {
				host = host[:i]
			}
			host = strings.TrimSuffix(host, ".")
			if host != "" && !strings.ContainsAny(host, " \t") {
				return host
			}
		}
	}
	return ""
}

func domainSource(domain string) string {
	if domain != "" {
		return "process_args"
	}
	return ""
}

func firstRemoteSocket(pid int) (remoteIP string, remotePort uint16, localIP string, localPort uint16, ok bool) {
	fdDir := "/proc/" + strconv.Itoa(pid) + "/fd"
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return "", 0, "", 0, false
	}
	inodes := make(map[string]struct{}, 16)
	for i, entry := range entries {
		if i >= 128 {
			break
		}
		target, err := os.Readlink(filepath.Join(fdDir, entry.Name()))
		if err != nil || !strings.HasPrefix(target, "socket:[") {
			continue
		}
		inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
		if inode != "" {
			inodes[inode] = struct{}{}
		}
	}
	if len(inodes) == 0 {
		return "", 0, "", 0, false
	}
	for _, name := range []string{"tcp", "tcp6"} {
		file, err := os.Open("/proc/" + strconv.Itoa(pid) + "/net/" + name)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 10 {
				continue
			}
			if _, found := inodes[fields[9]]; !found {
				continue
			}
			dstAddr, dstPort, err1 := decodeProcAddress(fields[2])
			srcAddr, srcPort, err2 := decodeProcAddress(fields[1])
			file.Close()
			if err1 != nil || err2 != nil || dstAddr.IsUnspecified() {
				return "", 0, "", 0, false
			}
			return dstAddr.String(), dstPort, srcAddr.String(), srcPort, true
		}
		file.Close()
	}
	return "", 0, "", 0, false
}

func decodeProcAddress(value string) (netip.Addr, uint16, error) {
	addressHex, portHex, found := strings.Cut(value, ":")
	if !found {
		return netip.Addr{}, 0, errors.New("invalid proc address")
	}
	raw, err := hex.DecodeString(addressHex)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	portValue, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	switch len(raw) {
	case 4:
		for i, j := 0, len(raw)-1; i < j; i, j = i+1, j-1 {
			raw[i], raw[j] = raw[j], raw[i]
		}
		addr, ok := netip.AddrFromSlice(raw)
		if !ok {
			return netip.Addr{}, 0, errors.New("invalid IPv4 address")
		}
		return addr, uint16(portValue), nil
	case 16:
		// /proc stores IPv6 as four little-endian 32-bit words.
		for block := 0; block < 16; block += 4 {
			raw[block], raw[block+3] = raw[block+3], raw[block]
			raw[block+1], raw[block+2] = raw[block+2], raw[block+1]
		}
		addr, ok := netip.AddrFromSlice(raw)
		if !ok {
			return netip.Addr{}, 0, errors.New("invalid IPv6 address")
		}
		return addr, uint16(portValue), nil
	default:
		return netip.Addr{}, 0, errors.New("unsupported proc address length")
	}
}
