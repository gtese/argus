package behavior

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gtese/argus/agent/internal/identity"
	v1 "github.com/gtese/argus/contracts/v1"
)

const (
	defaultMaxRemoteSessions = 1024
	defaultSessionCommandTTL = 5 * time.Second
	defaultTransferHintTTL   = 5 * time.Minute
)

var (
	ssUserPattern    = regexp.MustCompile(`\("([^"]+)",pid=(\d+)`)
	ssBytesSent      = regexp.MustCompile(`\bbytes_sent:(\d+)`)
	ssBytesReceived  = regexp.MustCompile(`\bbytes_received:(\d+)`)
	ssSessionStates  = map[string]struct{}{"ESTAB": {}, "CLOSE-WAIT": {}, "FIN-WAIT-1": {}, "FIN-WAIT-2": {}}
	portProtocolName = map[uint16]string{21: "ftp", 22: "ssh", 3389: "rdp"}
)

type sessionEgressSample struct {
	State         string
	LocalIP       string
	LocalPort     uint16
	RemoteIP      string
	RemotePort    uint16
	ProcessPID    int
	ProcessName   string
	BytesSent     uint64
	BytesReceived uint64
}

type remoteSessionState struct {
	FirstSeen  time.Time
	LastSeen   time.Time
	LastSent   uint64
	Protocol   string
	ProcessPID int
}

type sessionTransferHint struct {
	Process string
	Args    []string
	Expires time.Time
}

func defaultSessionSource(ctx context.Context) ([]byte, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, defaultSessionCommandTTL)
	defer cancel()
	return exec.CommandContext(cmdCtx, "ss", "-H", "-t", "-n", "-i", "-p").Output()
}

func (c *LinuxCollector) pollRemoteSessions(ctx context.Context, now time.Time, _ []Record) ([]Record, []string) {
	source := c.opts.SessionSource
	if source == nil {
		source = defaultSessionSource
	}
	raw, err := source(ctx)
	if err != nil {
		return nil, []string{"remote_session_egress_unavailable"}
	}
	samples := parseSSSessionSamples(raw)
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.sessionStates == nil {
		c.sessionStates = make(map[string]remoteSessionState)
	}
	if c.sessionUsers == nil {
		c.sessionUsers = make(map[string]string)
	}
	seen := make(map[string]struct{}, len(samples))
	records := make([]Record, 0, len(samples))
	for _, sample := range samples {
		protocol := sessionProtocol(sample.LocalPort, sample.ProcessName)
		if protocol == "" || sample.RemoteIP == "" || sample.RemotePort == 0 {
			continue
		}
		if sample.BytesSent == 0 {
			continue
		}
		key := sessionFlowKey(protocol, sample)
		seen[key] = struct{}{}
		previous, existed := c.sessionStates[key]
		delta := sample.BytesSent
		firstSeen := now
		if existed {
			firstSeen = previous.FirstSeen
			if sample.BytesSent >= previous.LastSent {
				delta = sample.BytesSent - previous.LastSent
			}
		}
		c.sessionStates[key] = remoteSessionState{
			FirstSeen: firstSeen, LastSeen: now, LastSent: sample.BytesSent,
			Protocol: protocol, ProcessPID: sample.ProcessPID,
		}
		if delta == 0 {
			continue
		}
		transferProcess, transferArgs, transferFiles := c.confirmedFileTransferProcess(sample, protocol, now)
		if transferProcess == "" {
			// Raw SSH terminal output, desktop frames, and other protocol
			// traffic are not evidence that a file was transferred.
			continue
		}
		if v1.RemoteTransferDirection(transferProcess, transferArgs) == v1.TransferDirectionInbound {
			// Client-to-server uploads are permitted. Their process.exec record
			// remains in the audit trail, but SSH socket acknowledgements or
			// terminal progress must not be labelled as returned files.
			continue
		}
		record := c.remoteSessionRecord(sessionKey(key), sample, protocol, transferProcess, transferArgs, transferFiles, delta, now.Sub(firstSeen), now)
		records = append(records, record)
	}
	for key, state := range c.sessionStates {
		if _, ok := seen[key]; !ok && now.Sub(state.LastSeen) > 10*time.Minute {
			delete(c.sessionStates, key)
		}
	}
	for pid, hint := range c.sessionTransferHints {
		if !now.Before(hint.Expires) {
			delete(c.sessionTransferHints, pid)
			delete(c.sessionTransferFiles, pid)
		}
	}
	for len(c.sessionStates) > defaultMaxRemoteSessions {
		var oldestKey string
		var oldest time.Time
		for key, state := range c.sessionStates {
			if oldest.IsZero() || state.LastSeen.Before(oldest) {
				oldest = state.LastSeen
				oldestKey = key
			}
		}
		delete(c.sessionStates, oldestKey)
	}
	sort.Slice(records, func(i, j int) bool {
		return records[i].Attributes["session_id"] < records[j].Attributes["session_id"]
	})
	return records, nil
}

func (c *LinuxCollector) remoteSessionRecord(sessionID string, sample sessionEgressSample, protocol, transferProcess string, transferArgs []string, transferFiles []transferFileMetadata, delta uint64, duration time.Duration, now time.Time) Record {
	program := sample.ProcessName
	if program == "" {
		program = sessionFallbackProgram(protocol)
	}
	actor := &v1.Actor{
		UID: 0, EUID: 0, Username: "unknown", AccountSource: identity.SourceUnknown, SessionID: sessionID,
	}
	var process *v1.Process
	accountSource := "unknown"
	if sample.ProcessPID > 0 {
		if info, err := c.readProcess(sample.ProcessPID); err == nil {
			actor = cloneActor(info.actor)
			actor.SessionID = sessionID
			process = cloneProcess(info.process)
			accountSource = "process_uid"
			if program == "" {
				program = filepathBase(info.process.Executable)
			}
		}
	}
	if username := c.sshSessionUser(sample.RemoteIP, sample.RemotePort); username != "" {
		actor.Username = username
		actor.AccountSource = identity.SourceUnknown
		accountSource = "auth_log"
		if c.accounts != nil {
			account := c.accounts.ResolveUsername(username)
			actor.AccountSource = account.Source
			if actor.AccountSource == "" {
				actor.AccountSource = identity.SourceUnknown
			}
			if account.Known {
				actor.Username = account.Username
				actor.UID, actor.EUID = account.UID, account.UID
			}
		}
	}
	if process == nil {
		process = &v1.Process{PID: sample.ProcessPID, Executable: program}
	}
	flow := &v1.Flow{
		SourceIP: sample.LocalIP, SourcePort: sample.LocalPort,
		DestinationIP: sample.RemoteIP, DestinationPort: sample.RemotePort,
		Protocol: "tcp", DomainVisibility: v1.VisibilityUnknown,
		BytesOut: delta, DurationMillis: uint64(duration / time.Millisecond),
	}
	attributes := map[string]string{
		"session_id":              sessionID,
		"protocol":                protocol,
		"audit_level":             "file_transfer_confirmed",
		"file_transfer_confirmed": "true",
		"transfer_process":        cleanValue(transferProcess),
		"local_ip":                sample.LocalIP,
		"local_port":              strconv.Itoa(int(sample.LocalPort)),
		"remote_ip":               sample.RemoteIP,
		"remote_port":             strconv.Itoa(int(sample.RemotePort)),
		"bytes_out_total":         strconv.FormatUint(sample.BytesSent, 10),
		"bytes_out_delta":         strconv.FormatUint(delta, 10),
		"bytes_in_total":          strconv.FormatUint(sample.BytesReceived, 10),
		"program_name":            cleanValue(program),
		"account_source":          accountSource,
		"content_visibility":      string(v1.VisibilityUnsupported),
		"session_scope":           "confirmed_file_transfer_return",
	}
	if len(transferArgs) > 0 {
		if encoded, err := json.Marshal(transferArgs); err == nil {
			attributes["transfer_args"] = string(encoded)
		}
	}
	for key, value := range transferFileAttributes(transferFiles) {
		attributes[key] = value
	}
	return Record{
		ObservedAt: now, Kind: v1.EventKindRemoteEgress,
		Actor: actor, Process: process, Flow: flow,
		Attributes: attributes,
	}
}

func (c *LinuxCollector) confirmedFileTransferProcess(sample sessionEgressSample, protocol string, now time.Time) (string, []string, []transferFileMetadata) {
	if protocol != "ssh" || sample.ProcessPID <= 0 {
		return "", nil, nil
	}
	byPID := make(map[int]procInfo, len(c.processes))
	for _, info := range c.processes {
		byPID[info.process.PID] = info
	}
	for _, child := range c.processes {
		if !isFileTransferProcess(child.process.Executable) {
			continue
		}
		parent := child.process.PPID
		for depth := 0; depth < 32 && parent > 1; depth++ {
			if parent == sample.ProcessPID {
				delete(c.sessionTransferHints, sample.ProcessPID)
				files := append([]transferFileMetadata(nil), c.sessionTransferFiles[sample.ProcessPID]...)
				args := append([]string(nil), child.process.Args...)
				return filepathBase(child.process.Executable), args, files
			}
			info, ok := byPID[parent]
			if !ok || info.process.PPID == parent {
				break
			}
			parent = info.process.PPID
		}
	}
	if hint, ok := c.sessionTransferHints[sample.ProcessPID]; ok && now.Before(hint.Expires) {
		// A short-lived transfer process may have exited before this poll.
		// Consume the hint so later terminal output is never attributed to it.
		files := append([]transferFileMetadata(nil), c.sessionTransferFiles[sample.ProcessPID]...)
		args := append([]string(nil), hint.Args...)
		delete(c.sessionTransferHints, sample.ProcessPID)
		delete(c.sessionTransferFiles, sample.ProcessPID)
		return hint.Process, args, files
	}
	return "", nil, nil
}

func (c *LinuxCollector) noteSessionFileTransfer(info procInfo, now time.Time) {
	if !isFileTransferProcess(info.process.Executable) || info.process.PID <= 0 {
		return
	}
	byPID := make(map[int]procInfo, len(c.processes))
	for _, candidate := range c.processes {
		byPID[candidate.process.PID] = candidate
	}
	parent := info.process.PPID
	for depth := 0; depth < 32 && parent > 1; depth++ {
		ancestor, ok := byPID[parent]
		if !ok {
			break
		}
		if strings.Contains(strings.ToLower(ancestor.process.Executable), "sshd") {
			c.sessionMu.Lock()
			if c.sessionTransferHints == nil {
				c.sessionTransferHints = make(map[int]sessionTransferHint)
			}
			for pid, hint := range c.sessionTransferHints {
				if !now.Before(hint.Expires) {
					delete(c.sessionTransferHints, pid)
				}
			}
			c.sessionTransferHints[parent] = sessionTransferHint{
				Process: filepathBase(info.process.Executable),
				Args:    append([]string(nil), info.process.Args...),
				Expires: now.Add(defaultTransferHintTTL),
			}
			c.transferProcessParents[info.process.PID] = parent
			c.sessionMu.Unlock()
			return
		}
		if ancestor.process.PPID == parent {
			break
		}
		parent = ancestor.process.PPID
	}
}

func isFileTransferProcess(executable string) bool {
	switch strings.ToLower(filepathBase(executable)) {
	case "sftp-server", "internal-sftp", "scp", "scp-server", "rsync", "rclone", "tar", "zip":
		return true
	default:
		return false
	}
}

func parseSSSessionSamples(raw []byte) []sessionEgressSample {
	lines := strings.Split(string(raw), "\n")
	var samples []sessionEgressSample
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if line == "" || strings.HasPrefix(line, "\t") || strings.HasPrefix(line, " ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		if _, ok := ssSessionStates[strings.ToUpper(fields[0])]; !ok {
			continue
		}
		localIP, localPort, ok := parseSSEndpoint(fields[3])
		if !ok {
			continue
		}
		remoteIP, remotePort, ok := parseSSEndpoint(fields[4])
		if !ok {
			continue
		}
		sample := sessionEgressSample{
			State: strings.ToUpper(fields[0]), LocalIP: localIP, LocalPort: localPort,
			RemoteIP: remoteIP, RemotePort: remotePort,
		}
		if len(fields) >= 6 {
			if match := ssUserPattern.FindStringSubmatch(strings.Join(fields[5:], " ")); len(match) == 3 {
				sample.ProcessName = match[1]
				sample.ProcessPID, _ = strconv.Atoi(match[2])
			}
		}
		var metrics strings.Builder
		for j := i + 1; j < len(lines); j++ {
			next := lines[j]
			if next == "" || (!strings.HasPrefix(next, "\t") && !strings.HasPrefix(next, " ")) {
				break
			}
			metrics.WriteString(next)
			i = j
		}
		metricText := metrics.String()
		if match := ssBytesSent.FindStringSubmatch(metricText); len(match) == 2 {
			sample.BytesSent, _ = strconv.ParseUint(match[1], 10, 64)
		}
		if match := ssBytesReceived.FindStringSubmatch(metricText); len(match) == 2 {
			sample.BytesReceived, _ = strconv.ParseUint(match[1], 10, 64)
		}
		samples = append(samples, sample)
	}
	return samples
}

func parseSSEndpoint(value string) (string, uint16, bool) {
	host, portText, err := net.SplitHostPort(value)
	if err != nil {
		return "", 0, false
	}
	host = strings.TrimPrefix(strings.Trim(host, "[]"), "::ffff:")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", 0, false
	}
	addr = addr.Unmap()
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return "", 0, false
	}
	return addr.String(), uint16(port), true
}

func sessionProtocol(localPort uint16, processName string) string {
	if name := portProtocolName[localPort]; name != "" {
		return name
	}
	if localPort >= 5900 && localPort <= 5999 {
		return "vnc"
	}
	processName = strings.ToLower(strings.TrimSpace(processName))
	switch {
	case strings.Contains(processName, "sshd"):
		return "ssh"
	case strings.Contains(processName, "vsftpd"), strings.Contains(processName, "pure-ftpd"),
		strings.Contains(processName, "proftpd"):
		return "ftp"
	case strings.Contains(processName, "xrdp"):
		return "rdp"
	case strings.Contains(processName, "vnc"):
		return "vnc"
	}
	return ""
}

func sessionFallbackProgram(protocol string) string {
	switch protocol {
	case "ssh":
		return "sshd"
	case "ftp":
		return "ftp-server"
	case "rdp":
		return "xrdp"
	case "vnc":
		return "vnc-server"
	default:
		return "remote-session"
	}
}

func sessionFlowKey(protocol string, sample sessionEgressSample) string {
	return fmt.Sprintf("%s|%s:%d|%s:%d|%d", protocol, sample.LocalIP, sample.LocalPort, sample.RemoteIP, sample.RemotePort, sample.ProcessPID)
}

func sessionKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:16])
}

func (c *LinuxCollector) updateSessionUsers(records []Record) {
	if len(records) == 0 {
		return
	}
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.sessionUsers == nil {
		c.sessionUsers = make(map[string]string)
	}
	for _, record := range records {
		if record.Actor == nil || record.Actor.Username == "" {
			continue
		}
		key := record.Attributes["source_ip"] + ":" + record.Attributes["source_port"]
		switch record.Kind {
		case v1.EventKindSessionStart:
			if record.Attributes["source_ip"] != "" && record.Attributes["source_port"] != "" {
				c.sessionUsers[key] = cleanValue(record.Actor.Username)
			}
		case v1.EventKindSessionEnd:
			if record.Attributes["source_ip"] != "" && record.Attributes["source_port"] != "" {
				delete(c.sessionUsers, key)
			} else {
				username := cleanValue(record.Actor.Username)
				for existingKey, existingUser := range c.sessionUsers {
					if existingUser == username {
						delete(c.sessionUsers, existingKey)
					}
				}
			}
		}
	}
	for len(c.sessionUsers) > 2048 {
		for key := range c.sessionUsers {
			delete(c.sessionUsers, key)
			break
		}
	}
}

func (c *LinuxCollector) sshSessionUser(remoteIP string, remotePort uint16) string {
	// Caller holds sessionMu.
	return c.sessionUsers[remoteIP+":"+strconv.Itoa(int(remotePort))]
}

func filepathBase(value string) string {
	value = strings.TrimRight(value, "/")
	if index := strings.LastIndexByte(value, '/'); index >= 0 {
		return value[index+1:]
	}
	return value
}
