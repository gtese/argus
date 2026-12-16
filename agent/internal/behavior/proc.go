package behavior

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gtese/argus/agent/internal/identity"
	v1 "github.com/gtese/argus/contracts/v1"
)

type procKey struct {
	pid   int
	start uint64
}

type procInfo struct {
	key     procKey
	actor   v1.Actor
	process v1.Process
}

type socketInfo struct {
	protocol string
	local    netip.Addr
	lport    uint16
	remote   netip.Addr
	rport    uint16
	inode    string
	state    string
}

type socketItem struct {
	socket socketInfo
	proc   procInfo
}

type flowKey struct {
	pid      int
	start    uint64
	protocol string
	local    string
	remote   string
	inode    string
}

type flowState struct {
	firstSeen time.Time
	proc      procInfo
	socket    socketInfo
}

func readProcess(procRoot string, pid int, users map[uint32]string, maxArgs, maxArgBytes int) (procInfo, error) {
	return readProcessWithLookup(procRoot, pid, maxArgs, maxArgBytes, func(uid uint32) identity.Account {
		if name := users[uid]; name != "" {
			return identity.Account{UID: uid, Username: name, Source: identity.SourceLocal, Known: true}
		}
		return identity.Account{UID: uid, Username: usernameFor(users, uid), Source: identity.SourceUnknown}
	})
}

func readProcessWithAccounts(procRoot string, pid int, accounts identity.Lookup, maxArgs, maxArgBytes int) (procInfo, error) {
	return readProcessWithLookup(procRoot, pid, maxArgs, maxArgBytes, func(uid uint32) identity.Account {
		if accounts == nil {
			return identity.Account{UID: uid, Username: usernameFor(nil, uid), Source: identity.SourceUnknown}
		}
		account := accounts.ResolveUID(uid)
		if account.Username == "" {
			account.UID = uid
			account.Username = usernameFor(nil, uid)
			account.Source = identity.SourceUnknown
		}
		return account
	})
}

func readProcessWithLookup(
	procRoot string,
	pid int,
	maxArgs, maxArgBytes int,
	resolve func(uint32) identity.Account,
) (procInfo, error) {
	base := filepath.Join(procRoot, strconv.Itoa(pid))
	statRaw, err := readSmallRegular(filepath.Join(base, "stat"), 8192)
	if err != nil {
		return procInfo{}, err
	}
	line := string(statRaw)
	closeParen := strings.LastIndexByte(line, ')')
	if closeParen < 0 || closeParen+2 >= len(line) {
		return procInfo{}, errors.New("invalid proc stat")
	}
	fields := strings.Fields(line[closeParen+1:])
	if len(fields) < 20 {
		return procInfo{}, errors.New("short proc stat")
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return procInfo{}, err
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return procInfo{}, err
	}
	uid := uint32(0)
	euid := uint32(0)
	if status, err := readSmallRegular(filepath.Join(base, "status"), 32*1024); err == nil {
		for _, raw := range strings.Split(string(status), "\n") {
			if strings.HasPrefix(raw, "Uid:") {
				parts := strings.Fields(strings.TrimPrefix(raw, "Uid:"))
				if len(parts) > 0 {
					parsed, parseErr := strconv.ParseUint(parts[0], 10, 32)
					if parseErr == nil {
						uid = uint32(parsed)
					}
				}
				if len(parts) > 1 {
					parsed, parseErr := strconv.ParseUint(parts[1], 10, 32)
					if parseErr == nil {
						euid = uint32(parsed)
					}
				}
				break
			}
		}
	}
	executable, _ := os.Readlink(filepath.Join(base, "exe"))
	executable = cleanValue(executable)
	if executable == "" {
		if comm, readErr := readSmallRegular(filepath.Join(base, "comm"), 4096); readErr == nil {
			executable = cleanValue(string(comm))
		}
	}
	workdir, _ := os.Readlink(filepath.Join(base, "cwd"))
	args := readArguments(filepath.Join(base, "cmdline"), maxArgs, maxArgBytes)
	if len(args) == 0 && executable != "" {
		args = []string{filepath.Base(executable)}
	}
	args = v1.RedactArgs(args)
	cgroup := readProcessCgroup(base)
	account := resolve(uid)
	if account.Username == "" {
		account.Username = usernameFor(nil, uid)
	}
	if account.Source == "" {
		account.Source = identity.SourceUnknown
	}
	return procInfo{
		key: procKey{pid: pid, start: start},
		actor: v1.Actor{
			UID:           uid,
			EUID:          euid,
			Username:      account.Username,
			AccountSource: account.Source,
		},
		process: v1.Process{
			PID:        pid,
			PPID:       ppid,
			Executable: executable,
			Args:       args,
			WorkDir:    cleanValue(workdir),
			Cgroup:     cgroup,
		},
	}, nil
}

func readProcessCgroup(base string) string {
	raw, err := readSmallRegular(filepath.Join(base, "cgroup"), 8192)
	if err != nil {
		return ""
	}
	var fallback string
	for _, line := range strings.Split(string(raw), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		path := cleanValue(parts[2])
		if path == "" {
			continue
		}
		if parts[1] == "name=systemd" {
			return boundText(path, 512)
		}
		if parts[0] == "0" && parts[1] == "" && fallback == "" {
			fallback = path
		}
	}
	return boundText(fallback, 512)
}

func boundText(value string, limit int) string {
	if len(value) > limit {
		return value[:limit]
	}
	return value
}

func (c *LinuxCollector) readProcess(pid int) (procInfo, error) {
	return readProcessWithAccounts(c.opts.ProcRoot, pid, c.accounts, c.opts.MaxArgs, c.opts.MaxArgBytes)
}

func readArguments(path string, maxArgs, maxBytes int) []string {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, int64(maxBytes)+1))
	if err != nil || len(raw) == 0 {
		return nil
	}
	if len(raw) > maxBytes {
		raw = raw[:maxBytes]
	}
	parts := bytes.Split(raw, []byte{0})
	if len(parts) > maxArgs {
		parts = parts[:maxArgs]
	}
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if len(part) == 0 {
			continue
		}
		out = append(out, cleanValue(string(part)))
	}
	return out
}

func readSmallRegular(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular proc file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("proc file exceeds limit")
	}
	return raw, nil
}

func readSocketOwners(procRoot string, processes map[procKey]procInfo, maxScans int) (map[string]procInfo, bool) {
	owners := make(map[string]procInfo)
	truncated := false
	keys := make([]procKey, 0, len(processes))
	for key := range processes {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].pid != keys[j].pid {
			return keys[i].pid < keys[j].pid
		}
		return keys[i].start < keys[j].start
	})
	scanned := 0
	for _, key := range keys {
		if scanned >= maxScans {
			truncated = true
			break
		}
		proc := processes[key]
		fdRoot := filepath.Join(procRoot, strconv.Itoa(proc.key.pid), "fd")
		entries, err := os.ReadDir(fdRoot)
		if err != nil {
			continue
		}
		if len(entries) > 256 {
			entries = entries[:256]
		}
		for _, entry := range entries {
			if scanned >= maxScans {
				truncated = true
				break
			}
			scanned++
			target, err := os.Readlink(filepath.Join(fdRoot, entry.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
			if _, exists := owners[inode]; !exists {
				owners[inode] = proc
			}
		}
	}
	return owners, truncated
}

func readSockets(procRoot string, owners map[string]procInfo, maxSockets int) ([]socketItem, []string, bool, error) {
	types := []struct {
		path  string
		proto string
		ipv6  bool
		udp   bool
	}{
		{"net/tcp", "tcp", false, false},
		{"net/tcp6", "tcp", true, false},
		{"net/udp", "udp", false, true},
		{"net/udp6", "udp", true, true},
	}
	var out []socketItem
	var unavailable []string
	truncated := false
	for _, typ := range types {
		path := filepath.Join(procRoot, typ.path)
		raw, err := readSmallRegular(path, DefaultMaxFileBytes*8)
		if err != nil {
			unavailable = append(unavailable, typ.path)
			continue
		}
		lines := strings.Split(string(raw), "\n")
		for _, line := range lines[1:] {
			fields := strings.Fields(line)
			if len(fields) < 10 {
				continue
			}
			if !typ.udp && fields[3] != "01" && fields[3] != "02" {
				continue
			}
			local, lport, ok := parseHexEndpoint(fields[1], typ.ipv6)
			if !ok {
				continue
			}
			remote, rport, ok := parseHexEndpoint(fields[2], typ.ipv6)
			if !ok || rport == 0 || remote.IsUnspecified() {
				continue
			}
			inode := fields[9]
			proc, ok := owners[inode]
			if !ok {
				continue
			}
			out = append(out, socketItem{
				socket: socketInfo{protocol: typ.proto, local: local, lport: lport, remote: remote, rport: rport, inode: inode, state: fields[3]},
				proc:   proc,
			})
			if len(out) >= maxSockets {
				truncated = true
				return out, unavailable, truncated, nil
			}
		}
	}
	return out, unavailable, truncated, nil
}

func parseHexEndpoint(value string, ipv6 bool) (netip.Addr, uint16, bool) {
	host, portHex, ok := strings.Cut(value, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	if ipv6 {
		if len(host) != 32 {
			return netip.Addr{}, 0, false
		}
		raw, err := hex.DecodeString(host)
		if err != nil || len(raw) != 16 {
			return netip.Addr{}, 0, false
		}
		for offset := 0; offset < 16; offset += 4 {
			raw[offset], raw[offset+3] = raw[offset+3], raw[offset]
			raw[offset+1], raw[offset+2] = raw[offset+2], raw[offset+1]
		}
		addr, ok := netip.AddrFromSlice(raw)
		return addr, uint16(port), ok
	}
	if len(host) != 8 {
		return netip.Addr{}, 0, false
	}
	raw, err := hex.DecodeString(host)
	if err != nil || len(raw) != 4 {
		return netip.Addr{}, 0, false
	}
	addr := net.IPv4(raw[3], raw[2], raw[1], raw[0]).To4()
	parsed, err := netip.ParseAddr(addr.String())
	return parsed, uint16(port), err == nil
}

func domainFromArgs(args []string, executable string) (string, string) {
	for _, arg := range args {
		if parsed, err := url.Parse(arg); err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Hostname() != "" {
			return normalizeDomain(parsed.Hostname()), "argv_url"
		}
	}
	if filepath.Base(executable) == "git" {
		for _, arg := range args {
			candidate := strings.TrimSpace(arg)
			if strings.HasPrefix(candidate, "ssh://") {
				if parsed, err := url.Parse(candidate); err == nil && parsed.Hostname() != "" {
					return normalizeDomain(parsed.Hostname()), "argv_git_remote"
				}
			}
			if at := strings.IndexByte(candidate, '@'); at >= 0 {
				if colon := strings.IndexAny(candidate[at+1:], ":/"); colon >= 0 {
					host := candidate[at+1 : at+1+colon]
					if normalizeDomain(host) != "" {
						return normalizeDomain(host), "argv_git_remote"
					}
				}
			}
		}
	}
	return "", ""
}

func normalizeDomain(value string) string {
	value = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	if len(value) > 253 || strings.ContainsAny(value, " \t\r\n/\\@") {
		return ""
	}
	return value
}

func (c *LinuxCollector) pollProcesses(ctx interface{ Done() <-chan struct{} }, now time.Time) ([]Record, int, []string) {
	select {
	case <-ctx.Done():
		return nil, 0, nil
	default:
	}
	entries, err := os.ReadDir(c.opts.ProcRoot)
	if err != nil {
		return nil, 0, []string{"proc_unavailable"}
	}
	first := !c.procInitialized
	current := make(map[procKey]procInfo)
	var records []Record
	var reasons []string
	selfPID := os.Getpid()
	for _, entry := range entries {
		if len(current) >= c.opts.MaxProcesses {
			reasons = append(reasons, "process_table_truncated")
			break
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 || pid == selfPID {
			continue
		}
		info, err := c.readProcess(pid)
		if err != nil {
			continue
		}
		current[info.key] = info
		if !first {
			if _, existed := c.processes[info.key]; !existed {
				records = append(records, Record{
					ObservedAt: now,
					Kind:       v1.EventKindProcessExec,
					Actor:      cloneActor(info.actor),
					Process:    cloneProcess(info.process),
				})
			}
		}
	}
	if !first {
		for key, old := range c.processes {
			if _, stillPresent := current[key]; !stillPresent {
				records = append(records, Record{
					ObservedAt: now,
					Kind:       v1.EventKindProcessExit,
					Actor:      cloneActor(old.actor),
					Process:    cloneProcess(old.process),
				})
			}
		}
	}
	c.processes = current
	c.procInitialized = true
	return records, len(current), reasons
}

func (c *LinuxCollector) pollNetwork(ctx interface{ Done() <-chan struct{} }, now time.Time) ([]Record, int, []string) {
	select {
	case <-ctx.Done():
		return nil, 0, nil
	default:
	}
	owners, fdTruncated := readSocketOwners(c.opts.ProcRoot, c.processes, c.opts.MaxFDScans)
	sockets, unavailable, socketTruncated, _ := readSockets(c.opts.ProcRoot, owners, c.opts.MaxSockets)
	if fdTruncated {
		unavailable = append(unavailable, "fd_scan_truncated")
	}
	if socketTruncated {
		unavailable = append(unavailable, "socket_table_truncated")
	}
	first := !c.netInitialized
	current := make(map[flowKey]flowState)
	var records []Record
	for _, item := range sockets {
		key := flowKey{
			pid: item.proc.key.pid, start: item.proc.key.start, protocol: item.socket.protocol,
			local:  item.socket.local.String() + ":" + strconv.Itoa(int(item.socket.lport)),
			remote: item.socket.remote.String() + ":" + strconv.Itoa(int(item.socket.rport)),
			inode:  item.socket.inode,
		}
		existing, existed := c.flows[key]
		if !existed {
			existing = flowState{firstSeen: now, proc: item.proc, socket: item.socket}
			if !first || c.opts.EmitInitial {
				domain, domainSource := domainFromArgs(item.proc.process.Args, item.proc.process.Executable)
				if hinted, ok := c.hints.lookup(item.socket, now); ok {
					domain, domainSource = hinted.Domain, hinted.Source
				}
				visibility := v1.VisibilityUnknown
				if domain != "" {
					visibility = v1.VisibilityKnown
				}
				viaProxy := c.opts.ProxyIP != "" && item.socket.remote.String() == c.opts.ProxyIP
				records = append(records, Record{
					ObservedAt: now,
					Kind:       v1.EventKindNetworkConnect,
					Actor:      cloneActor(item.proc.actor),
					Process:    cloneProcess(item.proc.process),
					Flow: &v1.Flow{
						SourceIP:         item.socket.local.String(),
						SourcePort:       item.socket.lport,
						DestinationIP:    item.socket.remote.String(),
						DestinationPort:  item.socket.rport,
						Protocol:         item.socket.protocol,
						Domain:           domain,
						DomainSource:     domainSource,
						DomainVisibility: visibility,
						ViaProxy:         viaProxy,
					},
					Attributes: map[string]string{
						"socket_state": item.socket.state,
						"source":       "proc_net_fallback",
					},
				})
			}
		}
		current[key] = existing
	}
	c.flows = current
	c.netInitialized = true
	return records, len(current), unavailable
}

func cloneActor(actor v1.Actor) *v1.Actor {
	value := actor
	return &value
}

func cloneProcess(process v1.Process) *v1.Process {
	value := process
	value.Args = append([]string(nil), process.Args...)
	return &value
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return cleanValue(err.Error())
}

func (s socketInfo) String() string {
	return fmt.Sprintf("%s %s:%d -> %s:%d", s.protocol, s.local, s.lport, s.remote, s.rport)
}
