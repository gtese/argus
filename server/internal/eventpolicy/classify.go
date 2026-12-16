package eventpolicy

import (
	"path/filepath"
	"strings"

	v1 "github.com/gtese/argus/contracts/v1"
)

const (
	OriginArgus  = "argus-agent"
	OriginZabbix = "zabbix"
	OriginKernel = "kernel"
	OriginHuman  = "human"
	OriginSystem = "system"

	ActorHuman   = "human"
	ActorService = "service"
	ActorKernel  = "kernel"
	ActorSystem  = "system"

	RelevanceSecurity   = "security"
	RelevanceAudit      = "audit"
	RelevanceOperations = "operations"
)

type Classification struct {
	Origin            string
	ActorType         string
	SecurityRelevance string
}

func ScopeIncludes(relevance, scope string) bool {
	switch scope {
	case "", "all":
		return true
	case "security":
		return relevance == RelevanceSecurity || relevance == RelevanceAudit ||
			relevance == "" || relevance == "unknown"
	case "operations":
		return relevance == RelevanceOperations
	default:
		return false
	}
}

// Classify separates risky or human behavior from high-confidence operational
// telemetry. Operational telemetry remains stored and searchable; it is only
// moved out of the default security review queue.
func Classify(event v1.Event, destinationClass string) Classification {
	basename := ""
	if event.Process != nil {
		rawName := event.Process.Executable
		if !strings.HasPrefix(rawName, "/") && strings.Contains(rawName, "/") {
			basename = strings.ToLower(rawName)
		} else {
			basename = strings.ToLower(filepath.Base(rawName))
		}
	}
	cgroup := ""
	if event.Process != nil {
		cgroup = strings.ToLower(event.Process.Cgroup)
	}

	switch event.Kind {
	case v1.EventKindClientHeartbeat, v1.EventKindInventorySudo,
		v1.EventKindInventoryFW, v1.EventKindInventoryPatch:
		return Classification{OriginArgus, ActorSystem, RelevanceOperations}
	}

	kernel := isKernelThread(basename, cgroup)
	rawExecutable := ""
	if event.Process != nil {
		rawExecutable = strings.TrimSpace(event.Process.Executable)
	}
	argus := isArgusService(cgroup, rawExecutable)
	zabbix := isZabbixService(cgroup, rawExecutable)
	humanSession := isHumanSessionCgroup(cgroup)

	actorType := ActorHuman
	switch {
	case kernel:
		actorType = ActorKernel
	case argus || zabbix:
		actorType = ActorService
	case event.Actor == nil:
		actorType = ActorSystem
	case event.Actor.UID < 1000 && !humanSession:
		actorType = ActorService
	}

	origin := OriginHuman
	switch {
	case argus:
		origin = OriginArgus
	case zabbix:
		origin = OriginZabbix
	case kernel:
		origin = OriginKernel
	case actorType != ActorHuman:
		origin = OriginSystem
	}

	// Exit records currently carry no exit code and duplicate process.exec.
	// Keep them in telemetry for investigations without presenting them as
	// independent security actions.
	if event.Kind == v1.EventKindProcessExit {
		return Classification{origin, actorType, RelevanceOperations}
	}

	if kernel && (event.Kind == v1.EventKindProcessExec || event.Kind == v1.EventKindNetworkConnect) {
		return Classification{OriginKernel, ActorKernel, RelevanceOperations}
	}
	if argus && (event.Kind == v1.EventKindProcessExec || event.Kind == v1.EventKindNetworkConnect) {
		return Classification{OriginArgus, ActorService, RelevanceOperations}
	}
	if actorType != ActorHuman && basename == "" && event.Kind == v1.EventKindProcessExec {
		return Classification{origin, actorType, RelevanceOperations}
	}
	if zabbix {
		if event.Kind == v1.EventKindProcessExec {
			return Classification{OriginZabbix, ActorService, RelevanceOperations}
		}
		if event.Kind == v1.EventKindNetworkConnect && destinationClass != "external" {
			return Classification{OriginZabbix, ActorService, RelevanceOperations}
		}
	}
	if event.Actor != nil && strings.EqualFold(event.Actor.Username, "zabbix") &&
		cgroup == "" && !humanSession && event.Kind == v1.EventKindProcessExec &&
		knownZabbixCommand(event, basename) {
		return Classification{OriginZabbix, ActorService, RelevanceOperations}
	}
	if event.Actor != nil && event.Actor.UID == 0 && !humanSession &&
		historicalOperationalCgroup(cgroup) && knownArgusInventoryCommand(event, basename) {
		return Classification{OriginArgus, ActorService, RelevanceOperations}
	}
	if event.Kind == v1.EventKindProcessExec && humanSession && event.Actor != nil && event.Actor.UID == 0 {
		return Classification{OriginHuman, ActorHuman, RelevanceAudit}
	}
	if event.Kind == v1.EventKindProcessExec && !highRiskProcess(event, basename) {
		return Classification{origin, actorType, RelevanceOperations}
	}
	if event.Kind == v1.EventKindRemoteEgress && event.Attributes["file_transfer_confirmed"] != "true" {
		return Classification{origin, actorType, RelevanceOperations}
	}

	switch event.Kind {
	case v1.EventKindContentMatch, v1.EventKindRemoteEgress,
		v1.EventKindBrowserNavigate, v1.EventKindClientDegraded,
		v1.EventKindAuthFailure, v1.EventKindSudoExec:
		return Classification{origin, actorType, RelevanceSecurity}
	case v1.EventKindSessionStart, v1.EventKindSessionEnd:
		return Classification{origin, actorType, RelevanceAudit}
	case v1.EventKindNetworkConnect:
		if destinationClass == "external" {
			return Classification{origin, actorType, RelevanceSecurity}
		}
		return Classification{origin, actorType, RelevanceAudit}
	default:
		return Classification{origin, actorType, RelevanceAudit}
	}
}

func highRiskProcess(event v1.Event, basename string) bool {
	if event.Process != nil {
		executable := strings.ToLower(strings.TrimSpace(event.Process.Executable))
		for _, prefix := range []string{"/tmp/", "/var/tmp/", "/dev/shm/"} {
			if strings.HasPrefix(executable, prefix) {
				return true
			}
		}
	}
	if basename == "git" {
		if event.Process == nil {
			return false
		}
		for index, argument := range event.Process.Args {
			lower := strings.ToLower(argument)
			if index > 0 && (lower == "push" || lower == "--receive-pack" || strings.HasPrefix(lower, "--receive-pack=")) {
				return true
			}
		}
		return false
	}
	switch basename {
	case "ssh", "scp", "sftp", "ssh-add", "ssh-agent",
		"rsync", "curl", "wget", "git-remote-https", "git-upload-pack", "git-receive-pack",
		"rclone", "aws", "gsutil", "az", "ossutil", "ossutil64", "coscmd", "s3cmd",
		"ftp", "lftp", "tnftp", "telnet", "nc", "ncat", "netcat", "socat",
		"sshfs", "smbclient", "mount.cifs", "openssl",
		"useradd", "userdel", "usermod", "groupadd", "groupdel", "groupmod",
		"passwd", "chpasswd", "chage", "gpasswd", "vipw", "vigr", "visudo",
		"chmod", "chown", "chgrp", "setfacl", "nmap", "tcpdump", "tshark",
		"firefox", "firefox-esr", "chrome", "google-chrome", "chromium", "chromium-browser",
		"microsoft-edge", "msedge", "codex", "claude", "gemini":
		return true
	}
	if event.Actor != nil && event.Actor.UID == 0 {
		switch basename {
		case "systemctl", "service", "mount", "umount", "dnf", "yum", "rpm":
			return true
		}
	}
	if event.Process == nil {
		return false
	}
	switch basename {
	case "bash", "sh", "dash", "zsh", "python", "python3", "perl", "ruby", "node":
		command := strings.ToLower(strings.Join(event.Process.Args, " "))
		for _, token := range []string{
			"scp ", "sftp ", "rsync ", "curl ", "wget ", "git ", "rclone ",
			"aws ", "gsutil ", "nc ", "ncat ", "socat ", "requests", "urllib",
			"http://", "https://", "upload", "base64 -d",
		} {
			if strings.Contains(command, token) {
				return true
			}
		}
	}
	return false
}

func isKernelThread(name, cgroup string) bool {
	if name == "" || (cgroup != "" && cgroup != "/" && cgroup != "0::/") {
		return false
	}
	for _, prefix := range []string{
		"kworker", "ksoftirqd", "migration/", "rcu_", "rcuc/", "rcub/",
		"cpuhp/", "idle_inject/", "irq/", "kswapd", "kcompactd", "khugepaged",
		"jbd2/", "kdevtmpfs", "kauditd", "khungtaskd", "oom_reaper",
		"scsi_eh_", "kthreadd", "kblockd", "watchdog/",
	} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func isArgusService(cgroup, executable string) bool {
	cgroup = strings.ToLower(strings.TrimSpace(cgroup))
	if cgroup != "" {
		return strings.HasSuffix(cgroup, "/argus-agent.service") ||
			strings.HasSuffix(cgroup, ":argus-agent.service")
	}
	return strings.EqualFold(strings.TrimSpace(executable), "/usr/local/bin/argus-agent")
}

func isZabbixService(cgroup, executable string) bool {
	cgroup = strings.ToLower(strings.TrimSpace(cgroup))
	if cgroup != "" {
		return strings.Contains(cgroup, "/zabbix-agent") ||
			strings.Contains(cgroup, ":zabbix-agent")
	}
	switch strings.ToLower(strings.TrimSpace(executable)) {
	case "/usr/sbin/zabbix_agentd", "/usr/sbin/zabbix_agent2", "/usr/bin/zabbix_agentd", "/usr/bin/zabbix_agent2":
		return true
	default:
		return false
	}
}

func isHumanSessionCgroup(cgroup string) bool {
	return strings.Contains(cgroup, "/user.slice/") ||
		strings.Contains(cgroup, "/user@") ||
		strings.Contains(cgroup, "/session-") ||
		strings.Contains(cgroup, "/init.scope/session-")
}

func historicalOperationalCgroup(cgroup string) bool {
	cgroup = strings.ToLower(strings.TrimSpace(cgroup))
	return cgroup == "" || cgroup == "/" || cgroup == "0::/" ||
		strings.Contains(cgroup, "/system.slice/") ||
		strings.Contains(cgroup, ":system.slice/")
}

func knownZabbixCommand(event v1.Event, basename string) bool {
	if event.Process == nil {
		return false
	}
	if basename == "zabbix_agentd" || basename == "zabbix_agent2" {
		return true
	}
	if basename != "bash" && basename != "sh" {
		return false
	}
	args := strings.ToLower(strings.Join(event.Process.Args, " "))
	return strings.Contains(args, "who | wc") ||
		strings.Contains(args, "zabbix_agent") ||
		strings.Contains(args, "system.run")
}

func knownArgusInventoryCommand(event v1.Event, basename string) bool {
	if event.Process == nil {
		return false
	}
	args := strings.ToLower(strings.Join(event.Process.Args, " "))
	executable := strings.ToLower(event.Process.Executable)
	command := executable + " " + args
	switch basename {
	case "cat":
		return strings.Contains(args, "/proc/stat") || strings.Contains(args, "/proc/meminfo")
	case "ps":
		return strings.Contains(args, "-axo")
	case "users", "pgrep", "findmnt", "ss", "rpm", "firewall-cmd", "timedatex",
		"kmod", "ldconfig", "pmvarrun", "systemd-cgroups-agent", "sleep", "date",
		"unlink", "rmdir", "krb5_child", "ldap_child", "gpo_child":
		return true
	case "sshd":
		return strings.Contains(args, "-d") || strings.Contains(args, "-ociphers")
	case "rm":
		return strings.Contains(args, "/var/lib/argus-agent") ||
			strings.Contains(args, "/usr/local/bin/.argus-agent")
	case "platform-python", "platform-python3", "platform-python3.6", "python3", "python":
		return strings.Contains(args, "/usr/bin/dnf") ||
			strings.Contains(args, "/usr/bin/rpm") ||
			strings.Contains(args, "firewall-cmd") ||
			strings.Contains(args, "needs-restarting")
	case "gawk", "awk":
		return strings.Contains(command, "memfree") || strings.Contains(command, "sum +=")
	case "dnf":
		return strings.Contains(args, "needs-restarting") || strings.Contains(args, "--setopt=cachedir=/var/lib/argus-agent")
	case "systemctl":
		return strings.Contains(args, "is-active firewalld")
	case "timedatectl":
		return strings.Contains(args, "show")
	case "ip":
		return strings.Contains(args, "route") || strings.Contains(args, "rule") ||
			strings.Contains(args, "addr")
	case "df", "gdbus", "grep":
		return true
	case "bash", "sh", "sh ":
		return strings.Contains(args, "who | wc") ||
			strings.Contains(args, "command -v") ||
			strings.Contains(args, "lsmod") ||
			strings.Contains(args, "base64 -d") ||
			strings.Contains(args, "/var/lib/argus-agent") ||
			strings.Contains(args, "df -t") ||
			strings.Contains(args, "ip route") ||
			strings.Contains(args, "ip rule") ||
			strings.Contains(args, "ip addr") ||
			strings.Contains(args, "grep default") ||
			strings.Contains(args, "grep 192.168.122.1")
	default:
		return false
	}
}
