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
	"microsoft-edge": {}, "msedge": {},
}

// filterSessionFocused retains authenticated human activity and transfer tools
// while dropping high-volume daemon process/network noise. Authentication,
// sudo, session summaries and remote return-traffic records remain intact.
func filterSessionFocused(records []Record) []Record {
	out := make([]Record, 0, len(records))
	for _, record := range records {
		switch record.Kind {
		case v1.EventKindSessionStart, v1.EventKindSessionEnd, v1.EventKindAuthFailure,
			v1.EventKindSudoExec, v1.EventKindRemoteEgress, v1.EventKindContentMatch,
			v1.EventKindBrowserNavigate, v1.EventKindClientDegraded:
			out = append(out, record)
			continue
		}
		if record.Actor != nil && record.Actor.UID >= 1000 {
			out = append(out, record)
			continue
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

// ProcessArgs avoids exposing a nil Process pointer in the filter helper.
func (r Record) ProcessArgs() []string {
	if r.Process == nil {
		return nil
	}
	return r.Process.Args
}
