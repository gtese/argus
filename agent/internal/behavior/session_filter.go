package behavior

import (
	"strings"

	v1 "github.com/gtese/argus/contracts/v1"
)

var transferExecutableNames = map[string]struct{}{
	"ssh": {}, "scp": {}, "sftp": {}, "ssh-add": {}, "ssh-agent": {},
	"rsync": {}, "curl": {}, "wget": {}, "git": {}, "git-remote-https": {},
	"git-upload-pack": {}, "git-receive-pack": {}, "rclone": {}, "aws": {},
	"gsutil": {}, "az": {}, "ossutil": {}, "ossutil64": {}, "coscmd": {},
	"s3cmd": {}, "ftp": {}, "lftp": {}, "tnftp": {}, "telnet": {}, "nc": {},
	"ncat": {}, "netcat": {}, "socat": {}, "sshfs": {}, "smbclient": {},
	"mount.cifs": {}, "openssl": {}, "firefox": {}, "firefox-esr": {},
	"chrome": {}, "google-chrome": {}, "chromium": {}, "chromium-browser": {},
	"microsoft-edge": {}, "msedge": {}, "tar": {}, "zip": {},
}

var containerRuntimeExecutables = map[string]struct{}{
	"/usr/bin/runc":                    {},
	"/runc":                            {},
	"/usr/bin/docker-runc":             {},
	"/usr/bin/containerd-shim-runc-v2": {},
}

// filterSessionFocused retains authenticated human activity and transfer tools
// while dropping high-volume daemon process/network noise. Authentication,
// sudo, session summaries and remote return-traffic records remain intact.
func filterSessionFocused(records []Record) []Record {
	out := make([]Record, 0, len(records))
	for _, record := range records {
		// Exit records duplicate process.exec and do not yet carry exit status.
		if record.Kind == v1.EventKindProcessExit {
			continue
		}
		if record.Process != nil && strings.Contains(strings.ToLower(record.Process.Cgroup), "argus-agent.service") {
			continue
		}
		if isContainerRuntimeBootstrap(record) {
			continue
		}
		switch record.Kind {
		case v1.EventKindSessionStart, v1.EventKindSessionEnd, v1.EventKindAuthFailure,
			v1.EventKindSudoExec, v1.EventKindRemoteEgress, v1.EventKindContentMatch,
			v1.EventKindBrowserNavigate, v1.EventKindClientDegraded,
			v1.EventKindNetworkConnect:
			out = append(out, record)
			continue
		}
		if record.Actor != nil && record.Actor.UID >= 1000 {
			if keepHumanProcess(record) {
				out = append(out, record)
			}
			continue
		}
		if record.Process != nil {
			cgroup := strings.ToLower(record.Process.Cgroup)
			if strings.Contains(cgroup, "/user.slice/") ||
				strings.Contains(cgroup, "/session-") ||
				strings.Contains(cgroup, "/user@") {
				out = append(out, record)
				continue
			}
			// Do not hide code execution inside an unclassified service. Only
			// known monitoring/collection services are removed above; the
			// platform separates other benign daemon activity into telemetry.
			if strings.Contains(cgroup, "/system.slice/") &&
				!strings.Contains(cgroup, "zabbix-agent") {
				out = append(out, record)
				continue
			}
		}
		executable := ""
		if record.Process != nil {
			executable = strings.ToLower(filepathBase(record.Process.Executable))
		}
		if executable == "" {
			if len(record.ProcessArgs()) > 0 {
				executable = strings.ToLower(filepathBase(record.Process.Args[0]))
			}
		}
		if _, ok := transferExecutableNames[executable]; ok {
			out = append(out, record)
		}
	}
	return out
}

// Container service processes such as runc only create namespaces and then
// exec the container entrypoint. Recording every bootstrap process adds large
// volumes without showing what a user did; the container workload's own exec
// and network events remain collected. Restrict this exclusion to trusted
// runtime paths running inside the host container service cgroup so a user or
// unrelated service cannot hide an executable by naming it runc.
func isContainerRuntimeBootstrap(record Record) bool {
	if record.Kind != v1.EventKindProcessExec || record.Process == nil ||
		record.Actor == nil || record.Actor.UID != 0 {
		return false
	}
	if _, ok := containerRuntimeExecutables[record.Process.Executable]; !ok {
		return false
	}
	cgroup := strings.ToLower(record.Process.Cgroup)
	return strings.Contains(cgroup, "/system.slice/containerd.service") ||
		strings.Contains(cgroup, "/system.slice/docker.service")
}

func keepHumanProcess(record Record) bool {
	if record.Kind != v1.EventKindProcessExec || record.Process == nil {
		return record.Kind == v1.EventKindSudoExec
	}
	executable := strings.ToLower(filepathBase(record.Process.Executable))
	args := strings.ToLower(strings.Join(record.Process.Args, " "))
	if executable == "git" {
		for index, argument := range record.Process.Args {
			lower := strings.ToLower(argument)
			if index > 0 && (lower == "push" || lower == "--receive-pack" || strings.HasPrefix(lower, "--receive-pack=")) {
				return true
			}
		}
		return false
	}
	if _, ok := transferExecutableNames[executable]; ok {
		return true
	}
	switch executable {
	case "codex", "claude", "gemini",
		"useradd", "userdel", "usermod", "groupadd", "groupdel", "groupmod",
		"passwd", "chpasswd", "chage", "gpasswd", "vipw", "vigr", "visudo",
		"chmod", "chown", "chgrp", "setfacl", "nmap", "tcpdump", "tshark":
		return true
	case "bash", "sh", "dash", "zsh", "python", "python3", "perl", "ruby", "node":
		for _, token := range []string{
			"scp ", "sftp ", "rsync ", "curl ", "wget ", "git ", "rclone ",
			"aws ", "gsutil ", "nc ", "ncat ", "socat ", "requests", "urllib",
			"http://", "https://", "upload", "base64 -d",
		} {
			if strings.Contains(args, token) {
				return true
			}
		}
	}
	return false
}

// ProcessArgs avoids exposing a nil Process pointer in the filter helper.
func (r Record) ProcessArgs() []string {
	if r.Process == nil {
		return nil
	}
	return r.Process.Args
}
