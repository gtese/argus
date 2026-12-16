package eventpolicy

import (
	"testing"

	v1 "github.com/gtese/argus/contracts/v1"
)

func TestClassifiesOperationalTelemetryWithoutHidingHumanOrExternalRisk(t *testing.T) {
	argusInventory := v1.Event{
		Kind:  v1.EventKindProcessExec,
		Actor: &v1.Actor{UID: 0, Username: "root"},
		Process: &v1.Process{Executable: "/usr/bin/cat", Args: []string{"cat", "/proc/stat"},
			Cgroup: "/system.slice/argus-agent.service"},
	}
	if got := Classify(argusInventory, ""); got.SecurityRelevance != RelevanceOperations || got.Origin != OriginArgus {
		t.Fatalf("Argus inventory classification = %+v", got)
	}
	dnfInventory := v1.Event{
		Kind:  v1.EventKindProcessExec,
		Actor: &v1.Actor{UID: 0, Username: "root"},
		Process: &v1.Process{
			Executable: "/usr/libexec/platform-python3.6",
			Args:       []string{"python3", "-s", "/usr/bin/dnf", "--quiet", "needs-restarting"},
		},
	}
	if got := Classify(dnfInventory, ""); got.SecurityRelevance != RelevanceOperations {
		t.Fatalf("legacy DNF inventory classification = %+v", got)
	}
	zabbixAgent := v1.Event{
		Kind:  v1.EventKindProcessExec,
		Actor: &v1.Actor{UID: 987, Username: "zabbix"},
		Process: &v1.Process{Executable: "/usr/sbin/zabbix_agentd",
			Cgroup: "/system.slice/zabbix-agent.service"},
	}
	if got := Classify(zabbixAgent, ""); got.SecurityRelevance != RelevanceOperations || got.Origin != OriginZabbix {
		t.Fatalf("Zabbix classification = %+v", got)
	}
	zabbixExternal := zabbixAgent
	zabbixExternal.Kind = v1.EventKindNetworkConnect
	if got := Classify(zabbixExternal, "external"); got.SecurityRelevance != RelevanceSecurity {
		t.Fatalf("external Zabbix connection was hidden: %+v", got)
	}
	humanRoot := v1.Event{
		Kind:  v1.EventKindProcessExec,
		Actor: &v1.Actor{UID: 0, Username: "root", AccountSource: "local"},
		Process: &v1.Process{Executable: "/usr/sbin/useradd", Args: []string{"useradd", "attacker"},
			Cgroup: "/user.slice/user-1423602104.slice/session-42.scope"},
	}
	if got := Classify(humanRoot, ""); got.SecurityRelevance != RelevanceAudit || got.ActorType != ActorHuman {
		t.Fatalf("human sudo command was hidden: %+v", got)
	}
	scp := v1.Event{
		Kind:    v1.EventKindProcessExec,
		Actor:   &v1.Actor{UID: 1423602104, Username: "linyiyao"},
		Process: &v1.Process{Executable: "/usr/bin/scp", Cgroup: "/user.slice/session-9.scope"},
	}
	if got := Classify(scp, ""); got.SecurityRelevance != RelevanceAudit || got.ActorType != ActorHuman {
		t.Fatalf("human transfer classification = %+v", got)
	}
	spoofedArgus := v1.Event{
		Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 1000, Username: "alice"},
		Process: &v1.Process{
			Executable: "/tmp/argus-agent-uploader", Args: []string{"argus-agent-uploader"},
			Cgroup: "/user.slice/user-1000.slice/session-8.scope",
		},
	}
	if got := Classify(spoofedArgus, ""); got.Origin == OriginArgus || got.SecurityRelevance != RelevanceAudit {
		t.Fatalf("spoofed Argus filename hid user executable: %+v", got)
	}
	rootSessionDiagnostic := v1.Event{
		Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 0, Username: "root"},
		Process: &v1.Process{
			Executable: "/usr/bin/cat", Args: []string{"cat", "/proc/stat"},
			Cgroup: "/user.slice/user-1000.slice/session-42.scope",
		},
	}
	if got := Classify(rootSessionDiagnostic, ""); got.SecurityRelevance != RelevanceAudit || got.Origin != OriginHuman {
		t.Fatalf("interactive root command was hidden by historical inventory template: %+v", got)
	}
	eda := v1.Event{
		Kind:  v1.EventKindProcessExec,
		Actor: &v1.Actor{UID: 1000, Username: "engineer"},
		Process: &v1.Process{
			Executable: "/eda/toolchain/bin/clang",
			Args:       []string{"clang", "--target=chip", "-c", "design.c"},
			Cgroup:     "/user.slice/user-1000.slice/session-7.scope",
		},
	}
	if got := Classify(eda, ""); got.SecurityRelevance != RelevanceOperations {
		t.Fatalf("ordinary engineering workload flooded audit queue: %+v", got)
	}
	gitStatus := v1.Event{
		Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 1000, Username: "engineer"},
		Process: &v1.Process{Executable: "/usr/bin/git", Args: []string{"git", "status"}},
	}
	if got := Classify(gitStatus, ""); got.SecurityRelevance != RelevanceOperations {
		t.Fatalf("local git status flooded audit queue: %+v", got)
	}
	gitPush := v1.Event{
		Kind: v1.EventKindProcessExec, Actor: &v1.Actor{UID: 1000, Username: "engineer"},
		Process: &v1.Process{Executable: "/usr/bin/git", Args: []string{"git", "-C", "/repo", "push", "origin", "main"}},
	}
	if got := Classify(gitPush, ""); got.SecurityRelevance != RelevanceAudit {
		t.Fatalf("git push was hidden: %+v", got)
	}
	content := v1.Event{Kind: v1.EventKindContentMatch}
	if got := Classify(content, "external"); got.SecurityRelevance != RelevanceSecurity {
		t.Fatalf("content match was hidden: %+v", got)
	}
	rawRemote := v1.Event{Kind: v1.EventKindRemoteEgress, Attributes: map[string]string{"bytes_out_delta": "2097152"}}
	if got := Classify(rawRemote, "internal"); got.SecurityRelevance != RelevanceOperations {
		t.Fatalf("raw session bytes were treated as file transfer: %+v", got)
	}
	confirmedRemote := v1.Event{Kind: v1.EventKindRemoteEgress, Attributes: map[string]string{
		"file_transfer_confirmed": "true", "transfer_process": "sftp-server",
	}}
	if got := Classify(confirmedRemote, "external"); got.SecurityRelevance != RelevanceSecurity {
		t.Fatalf("confirmed file transfer was hidden: %+v", got)
	}
	exit := v1.Event{
		Kind:    v1.EventKindProcessExit,
		Process: &v1.Process{Executable: "kworker/1:2", Cgroup: "/"},
	}
	if got := Classify(exit, ""); got.SecurityRelevance != RelevanceOperations || got.ActorType != ActorKernel {
		t.Fatalf("kernel exit classification = %+v", got)
	}
}
