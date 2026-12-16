package inventory

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	maxCommandOutput                 = 512 * 1024
	DefaultUpdateCheckTimeout        = 15 * time.Second
	DefaultOptionalCollectionTimeout = 20 * time.Second
)

type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out := &cappedBuffer{limit: maxCommandOutput}
	cmd.Stdout = out
	cmd.Stderr = out
	err := cmd.Run()
	return out.Bytes(), err
}

type cappedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	remaining := b.limit - b.buf.Len()
	if remaining > 0 {
		if len(p) > remaining {
			_, _ = b.buf.Write(p[:remaining])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *cappedBuffer) Bytes() []byte {
	return b.buf.Bytes()
}

type FirewallSummary struct {
	ServiceActive string   `json:"service_active"`
	Zone          string   `json:"zone,omitempty"`
	Target        string   `json:"target,omitempty"`
	Services      []string `json:"services,omitempty"`
	Ports         []string `json:"ports,omitempty"`
	RichRuleCount int      `json:"rich_rule_count"`
	RuleEngine    string   `json:"rule_engine"`
	RuleCount     int      `json:"rule_count"`
	RuleDigest    string   `json:"rule_digest,omitempty"`
	ListenPorts   []string `json:"listen_ports,omitempty"`
}

type Mount struct {
	Target string `json:"target"`
	FSType string `json:"fstype"`
}

type Snapshot struct {
	Hostname          string          `json:"hostname"`
	IP                string          `json:"ip"`
	OSName            string          `json:"os_name"`
	OSVersion         string          `json:"os_version"`
	KernelVersion     string          `json:"kernel_version"`
	UIDZeroAccounts   []string        `json:"uid_zero_accounts"`
	SudoMembers       []string        `json:"sudo_members"`
	SudoersFiles      int             `json:"sudoers_files"`
	SudoersDigest     string          `json:"sudoers_digest"`
	Firewall          FirewallSummary `json:"firewall"`
	Mounts            []Mount         `json:"mounts"`
	InstalledPackages int             `json:"installed_packages"`
	AvailableUpdates  int             `json:"available_updates"`
	UpdateCheck       string          `json:"update_check"`
	RebootRequired    bool            `json:"reboot_required"`
	NTPSynchronized   bool            `json:"ntp_synchronized"`
}

type Collector struct {
	Hostname      string
	IP            string
	OSReleasePath string
	KernelPath    string
	PasswdPath    string
	GroupPath     string
	SudoersPath   string
	SudoersDir    string
	RebootMarkers []string
	Runner        CommandRunner
	ReadFile      func(string) ([]byte, error)
	Lstat         func(string) (os.FileInfo, error)
	Glob          func(string) ([]string, error)
	PrimaryIP     func() (string, error)
	LookPath      func(string) (string, error)

	UpdateCheckTimeout        time.Duration
	OptionalCollectionTimeout time.Duration

	updateCheckedAt time.Time
	updateCount     int
	updateStatus    string
}

func NewCollector() *Collector {
	return &Collector{
		OSReleasePath:             "/etc/os-release",
		KernelPath:                "/proc/sys/kernel/osrelease",
		PasswdPath:                "/etc/passwd",
		GroupPath:                 "/etc/group",
		SudoersPath:               "/etc/sudoers",
		SudoersDir:                "/etc/sudoers.d",
		RebootMarkers:             []string{"/run/reboot-required", "/var/run/reboot-required"},
		Runner:                    ExecRunner{},
		ReadFile:                  os.ReadFile,
		Lstat:                     os.Lstat,
		Glob:                      filepath.Glob,
		PrimaryIP:                 PrimaryIP,
		LookPath:                  exec.LookPath,
		UpdateCheckTimeout:        DefaultUpdateCheckTimeout,
		OptionalCollectionTimeout: DefaultOptionalCollectionTimeout,
	}
}

func (c *Collector) withDefaults() Collector {
	out := Collector{}
	if c != nil {
		out = *c
	}
	defaults := NewCollector()
	if out.OSReleasePath == "" {
		out.OSReleasePath = defaults.OSReleasePath
	}
	if out.KernelPath == "" {
		out.KernelPath = defaults.KernelPath
	}
	if out.PasswdPath == "" {
		out.PasswdPath = defaults.PasswdPath
	}
	if out.GroupPath == "" {
		out.GroupPath = defaults.GroupPath
	}
	if out.SudoersPath == "" {
		out.SudoersPath = defaults.SudoersPath
	}
	if out.SudoersDir == "" {
		out.SudoersDir = defaults.SudoersDir
	}
	if out.Runner == nil {
		out.Runner = defaults.Runner
	}
	if out.ReadFile == nil {
		out.ReadFile = defaults.ReadFile
	}
	if out.Lstat == nil {
		out.Lstat = defaults.Lstat
	}
	if out.Glob == nil {
		out.Glob = defaults.Glob
	}
	if out.PrimaryIP == nil {
		out.PrimaryIP = defaults.PrimaryIP
	}
	if out.LookPath == nil {
		out.LookPath = defaults.LookPath
	}
	if len(out.RebootMarkers) == 0 {
		out.RebootMarkers = defaults.RebootMarkers
	}
	if out.UpdateCheckTimeout <= 0 {
		out.UpdateCheckTimeout = defaults.UpdateCheckTimeout
	}
	if out.OptionalCollectionTimeout <= 0 {
		out.OptionalCollectionTimeout = defaults.OptionalCollectionTimeout
	}
	return out
}

func PrimaryIP() (string, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "", fmt.Errorf("list interface addresses: %w", err)
	}
	for _, addr := range addrs {
		ip, _, err := net.ParseCIDR(addr.String())
		if err == nil && ip.To4() != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			return ip.String(), nil
		}
	}
	return "", errors.New("no non-loopback IPv4 address found")
}

func PrimaryIPForTarget(hostPort string) (string, error) {
	conn, err := net.DialTimeout("udp", hostPort, 2*time.Second)
	if err != nil {
		return "", fmt.Errorf("select route to %s: %w", hostPort, err)
	}
	defer conn.Close()
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || addr.IP == nil || addr.IP.IsUnspecified() {
		return "", errors.New("route selection did not return a local IP")
	}
	return addr.IP.String(), nil
}

func (c *Collector) Collect(ctx context.Context) (Snapshot, error) {
	cfg := c.withDefaults()
	hostname := strings.TrimSpace(cfg.Hostname)
	if hostname == "" {
		var err error
		hostname, err = os.Hostname()
		if err != nil {
			return Snapshot{}, fmt.Errorf("read hostname: %w", err)
		}
	}
	ip := strings.TrimSpace(cfg.IP)
	if ip == "" {
		var err error
		ip, err = cfg.PrimaryIP()
		if err != nil {
			return Snapshot{}, err
		}
	}
	if net.ParseIP(ip) == nil {
		return Snapshot{}, fmt.Errorf("invalid primary IP %q", ip)
	}
	osRelease, err := cfg.ReadFile(cfg.OSReleasePath)
	if err != nil {
		return Snapshot{}, fmt.Errorf("read OS release: %w", err)
	}
	osName, osVersion := parseOSRelease(osRelease)
	kernelBytes, err := cfg.ReadFile(cfg.KernelPath)
	if err != nil {
		return Snapshot{}, fmt.Errorf("read kernel version: %w", err)
	}
	passwdBytes, err := cfg.ReadFile(cfg.PasswdPath)
	if err != nil {
		return Snapshot{}, fmt.Errorf("read passwd: %w", err)
	}
	groupBytes, err := cfg.ReadFile(cfg.GroupPath)
	if err != nil {
		return Snapshot{}, fmt.Errorf("read group: %w", err)
	}
	uidZero, sudoMembers := parseAccounts(passwdBytes, groupBytes)
	optionalCtx, cancelOptional := context.WithTimeout(ctx, cfg.OptionalCollectionTimeout)
	defer cancelOptional()
	sudoersFiles, sudoersDigest := collectSudoersDigest(cfg, optionalCtx)
	snapshot := Snapshot{
		Hostname:        hostname,
		IP:              ip,
		OSName:          osName,
		OSVersion:       osVersion,
		KernelVersion:   strings.TrimSpace(string(kernelBytes)),
		UIDZeroAccounts: uidZero,
		SudoMembers:     sudoMembers,
		SudoersFiles:    sudoersFiles,
		SudoersDigest:   sudoersDigest,
	}
	snapshot.Firewall = collectFirewall(optionalCtx, cfg)
	snapshot.Mounts = collectMounts(optionalCtx, cfg)
	snapshot.NTPSynchronized = collectNTP(optionalCtx, cfg)
	snapshot.InstalledPackages = collectPackageCount(optionalCtx, cfg)
	snapshot.AvailableUpdates, snapshot.UpdateCheck = c.collectUpdates(optionalCtx, cfg)
	snapshot.RebootRequired = collectRebootRequired(optionalCtx, cfg)
	return snapshot, nil
}

func parseOSRelease(raw []byte) (string, string) {
	values := make(map[string]string)
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		values[key] = strings.Trim(value, `"'`)
	}
	name := values["PRETTY_NAME"]
	if name == "" {
		name = strings.TrimSpace(values["NAME"] + " " + values["VERSION"])
	}
	version := values["VERSION_ID"]
	if version == "" {
		version = values["VERSION"]
	}
	return name, version
}

func parseAccounts(passwdRaw, groupRaw []byte) ([]string, []string) {
	type passwdEntry struct {
		name string
		gid  string
	}
	var uidZero []string
	var users []passwdEntry
	sc := bufio.NewScanner(bytes.NewReader(passwdRaw))
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ":")
		if len(fields) < 4 {
			continue
		}
		uid, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil {
			continue
		}
		users = append(users, passwdEntry{name: fields[0], gid: fields[3]})
		if uid == 0 {
			uidZero = append(uidZero, fields[0])
		}
	}
	sudoGIDs := make(map[string]struct{})
	memberSet := make(map[string]struct{})
	sc = bufio.NewScanner(bytes.NewReader(groupRaw))
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ":")
		if len(fields) < 4 {
			continue
		}
		if fields[0] != "wheel" && fields[0] != "sudo" {
			continue
		}
		sudoGIDs[fields[2]] = struct{}{}
		for _, member := range strings.Split(fields[3], ",") {
			member = strings.TrimSpace(member)
			if member != "" {
				memberSet[member] = struct{}{}
			}
		}
	}
	for _, user := range users {
		if _, ok := sudoGIDs[user.gid]; ok {
			memberSet[user.name] = struct{}{}
		}
	}
	sudoMembers := make([]string, 0, len(memberSet))
	for member := range memberSet {
		sudoMembers = append(sudoMembers, member)
	}
	sort.Strings(uidZero)
	sort.Strings(sudoMembers)
	return uidZero, sudoMembers
}

func collectSudoersDigest(cfg Collector, ctx context.Context) (int, string) {
	paths := []string{cfg.SudoersPath}
	if matched, err := cfg.Glob(filepath.Join(cfg.SudoersDir, "*")); err == nil {
		sort.Strings(matched)
		paths = append(paths, matched...)
	}
	h := sha256.New()
	count := 0
	for _, path := range paths {
		select {
		case <-ctx.Done():
			return count, ""
		default:
		}
		info, err := cfg.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		content, err := cfg.ReadFile(path)
		if err != nil {
			continue
		}
		count++
		_, _ = fmt.Fprintf(h, "%s\x00%d\x00", filepath.Base(path), len(content))
		_, _ = h.Write(content)
		_, _ = h.Write([]byte{0})
	}
	if count == 0 {
		return 0, ""
	}
	return count, hex.EncodeToString(h.Sum(nil))
}

func collectFirewall(ctx context.Context, cfg Collector) FirewallSummary {
	summary := FirewallSummary{ServiceActive: "unknown", RuleEngine: "unavailable"}
	if _, err := cfg.LookPath("systemctl"); err == nil {
		out, _ := cfg.Runner.Run(ctx, "systemctl", "is-active", "firewalld")
		state := strings.TrimSpace(string(out))
		if state != "" {
			summary.ServiceActive = state
		}
	}
	if summary.ServiceActive == "active" {
		out, err := cfg.Runner.Run(ctx, "firewall-cmd", "--list-all")
		if err == nil {
			summary.RuleEngine = "firewalld"
			parseFirewallOutput(string(out), &summary)
			parts := []string{"runtime\n" + string(out)}
			if permanent, permErr := cfg.Runner.Run(ctx, "firewall-cmd", "--permanent", "--list-all"); permErr == nil {
				parts = append(parts, "permanent\n"+string(permanent))
			}
			summary.RuleDigest = rulesDigest(parts...)
			summary.ListenPorts = collectListenPorts(ctx, cfg)
			return summary
		}
	}
	if _, err := cfg.LookPath("nft"); err == nil {
		out, err := cfg.Runner.Run(ctx, "nft", "list", "ruleset")
		if err == nil {
			summary.RuleEngine = "nftables"
			for _, line := range strings.Split(string(out), "\n") {
				trimmed := strings.TrimSpace(line)
				if trimmed != "" && !strings.HasPrefix(trimmed, "table ") && trimmed != "}" {
					summary.RuleCount++
				}
			}
			summary.RuleDigest = rulesDigest("nftables\n" + string(out))
		}
	}
	if summary.RuleEngine == "unavailable" || summary.RuleEngine == "nftables" && strings.TrimSpace(summary.RuleDigest) == "" {
		var saved []string
		if _, err := cfg.LookPath("iptables-save"); err == nil {
			if out, runErr := cfg.Runner.Run(ctx, "iptables-save"); runErr == nil && strings.TrimSpace(string(out)) != "" {
				saved = append(saved, "ipv4\n"+string(out))
			}
		}
		if _, err := cfg.LookPath("ip6tables-save"); err == nil {
			if out, runErr := cfg.Runner.Run(ctx, "ip6tables-save"); runErr == nil && strings.TrimSpace(string(out)) != "" {
				saved = append(saved, "ipv6\n"+string(out))
			}
		}
		if len(saved) > 0 {
			summary.RuleEngine = "iptables"
			summary.RuleDigest = rulesDigest(saved...)
			for _, block := range saved {
				for _, line := range strings.Split(block, "\n") {
					line = strings.TrimSpace(line)
					if line != "" && !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "*") &&
						!strings.HasPrefix(line, "COMMIT") && !strings.HasPrefix(line, "ipv4") && !strings.HasPrefix(line, "ipv6") {
						summary.RuleCount++
					}
				}
			}
		}
	}
	summary.ListenPorts = collectListenPorts(ctx, cfg)
	return summary
}

func rulesDigest(parts ...string) string {
	h := sha256.New()
	wrote := false
	for _, part := range parts {
		lines := strings.Split(part, "\n")
		if len(lines) == 0 {
			continue
		}
		_, _ = fmt.Fprintf(h, "%s\n", strings.TrimSpace(lines[0]))
		wrote = true
		for _, line := range lines[1:] {
			canonical := strings.Join(strings.Fields(line), " ")
			if canonical == "" {
				continue
			}
			_, _ = fmt.Fprintf(h, "%s\n", canonical)
		}
	}
	if !wrote {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func collectListenPorts(ctx context.Context, cfg Collector) []string {
	if _, err := cfg.LookPath("ss"); err != nil {
		return nil
	}
	out, err := cfg.Runner.Run(ctx, "ss", "-H", "-lntu")
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		local := strings.TrimSpace(fields[4])
		index := strings.LastIndex(local, ":")
		if index <= 0 || index == len(local)-1 {
			continue
		}
		host := strings.TrimSpace(local[:index])
		if strings.HasPrefix(host, "[") {
			if end := strings.Index(host, "]"); end > 0 {
				host = host[:end+1]
			}
		} else if zone := strings.LastIndex(host, "%"); zone >= 0 {
			host = host[:zone]
		}
		port := local[index+1:]
		if host == "*" {
			host = "0.0.0.0"
		}
		if host == "" {
			continue
		}
		seen[strings.ToLower(host)+":"+port] = struct{}{}
	}
	outPorts := make([]string, 0, len(seen))
	for value := range seen {
		outPorts = append(outPorts, value)
	}
	sort.Strings(outPorts)
	if len(outPorts) > 1024 {
		outPorts = outPorts[:1024]
	}
	return outPorts
}

func parseFirewallOutput(output string, summary *FirewallSummary) {
	inRichRules := false
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if inRichRules {
			if trimmed == "" {
				continue
			}
			if strings.HasPrefix(trimmed, "rule ") || strings.HasPrefix(trimmed, "rich rule ") {
				summary.RichRuleCount++
				continue
			}
			if strings.Contains(trimmed, ":") {
				inRichRules = false
			} else {
				continue
			}
		}
		key, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "zone":
			summary.Zone = value
		case "target":
			summary.Target = value
		case "services":
			if value != "" {
				summary.Services = strings.Fields(value)
			}
		case "ports":
			if value != "" {
				summary.Ports = strings.Fields(value)
			}
		case "rich rules":
			inRichRules = true
			if value != "" {
				summary.RichRuleCount++
			}
		}
	}
}

func collectMounts(ctx context.Context, cfg Collector) []Mount {
	if _, err := cfg.LookPath("findmnt"); err != nil {
		return nil
	}
	out, err := cfg.Runner.Run(ctx, "findmnt", "-rn", "-o", "TARGET,FSTYPE")
	if err != nil {
		return nil
	}
	var mounts []Mount
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		mounts = append(mounts, Mount{Target: fields[0], FSType: fields[1]})
		if len(mounts) == 100 {
			break
		}
	}
	return mounts
}

func collectNTP(ctx context.Context, cfg Collector) bool {
	out, err := cfg.Runner.Run(ctx, "timedatectl", "show", "-p", "NTPSynchronized", "--value")
	return err == nil && strings.EqualFold(strings.TrimSpace(string(out)), "yes")
}

func collectPackageCount(ctx context.Context, cfg Collector) int {
	out, err := cfg.Runner.Run(ctx, "rpm", "-qa")
	if err != nil {
		return 0
	}
	count := 0
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) != "" {
			count++
		}
	}
	return count
}

func (c *Collector) collectUpdates(ctx context.Context, cfg Collector) (int, string) {
	if !c.updateCheckedAt.IsZero() {
		retention := 6 * time.Hour
		if c.updateStatus != "ok" {
			retention = 15 * time.Minute
		}
		if time.Since(c.updateCheckedAt) < retention {
			return c.updateCount, c.updateStatus
		}
	}
	checkCtx, cancel := context.WithTimeout(ctx, cfg.UpdateCheckTimeout)
	defer cancel()
	out, err := cfg.Runner.Run(
		checkCtx, "dnf", "-q",
		"--setopt=cachedir=/var/lib/argus-agent/dnf-cache",
		"--setopt=logdir=/var/lib/argus-agent",
		"--setopt=logfile=/var/lib/argus-agent/dnf.log",
		"--setopt=persistdir=/var/lib/argus-agent/dnf-persist",
		"--setopt=timeout=10",
		"--setopt=retries=1",
		"--disablerepo=*",
		"--enablerepo=baseos-local,appstream-local,extras-local,powertools-local,plus-local,epel-local",
		"check-update",
	)
	trimmed := strings.TrimSpace(string(out))
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 100 {
			c.updateCheckedAt = time.Now()
			c.updateCount = 0
			c.updateStatus = "unavailable"
			return 0, "unavailable"
		}
	}
	if trimmed == "" {
		c.updateCheckedAt = time.Now()
		c.updateCount = 0
		c.updateStatus = "ok"
		return 0, "ok"
	}
	count := 0
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Last metadata expiration") || strings.HasPrefix(line, "Security:") {
			continue
		}
		count++
	}
	c.updateCheckedAt = time.Now()
	c.updateCount = count
	c.updateStatus = "ok"
	return count, "ok"
}

func collectRebootRequired(ctx context.Context, cfg Collector) bool {
	for _, marker := range cfg.RebootMarkers {
		if _, err := os.Stat(marker); err == nil {
			return true
		}
	}
	out, err := cfg.Runner.Run(ctx, "dnf", "needs-restarting", "-r")
	return strings.Contains(string(out), "Reboot is required") || (err != nil && strings.Contains(string(out), "Reboot is required"))
}
