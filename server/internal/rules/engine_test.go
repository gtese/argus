package rules

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/store"
)

type ruleHarness struct {
	t        *testing.T
	repo     *store.MemoryStore
	ops      *store.MemoryOps
	deviceID string
	base     time.Time
	seq      uint64
	prevHash string
}

func newUserTransferEngine(repo *store.MemoryStore, ops *store.MemoryOps) *Engine {
	return New(repo, ops, Config{
		Interval: time.Minute, OfflineAfter: 15 * time.Minute,
		CertificateWindow: time.Hour, QueueWarning: 80,
		AggregationWindow: 5 * time.Minute, JobLookback: 24 * time.Hour,
		SystemChangeAlerts: false, RemoteSessionBytes: DefaultRemoteSessionBytes,
	})
}

func TestSystemChangeAlertsDisabledByDefaultButInventoryEventsRemain(t *testing.T) {
	h := newRuleHarness(t, "172.16.50.135")
	ctx := context.Background()
	h.add(h.base, v1.EventKindInventorySudo, map[string]string{
		"uid_zero_accounts": "root", "sudo_members": "old",
		"sudoers_files": "1", "sudoers_digest": "one",
	})
	h.add(h.base.Add(time.Minute), v1.EventKindInventorySudo, map[string]string{
		"uid_zero_accounts": "root,newroot", "sudo_members": "old",
		"sudoers_files": "2", "sudoers_digest": "two",
	})
	alerts, err := newUserTransferEngine(h.repo, h.ops).Evaluate(ctx, h.base.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, alert := range alerts {
		switch alert.Kind {
		case "root_equivalent_added", "sudoers_changed", "firewall_changed", "firewall_port_opened", "listening_port_added":
			t.Fatalf("system change alert emitted while disabled: %#v", alert)
		}
	}
	events, _, err := h.repo.ListEventsPage(ctx, store.EventQuery{
		DeviceID: h.deviceID, Kind: string(v1.EventKindInventorySudo), Limit: 10,
	})
	if err != nil || len(events) != 2 {
		t.Fatalf("inventory events = %d, err=%v", len(events), err)
	}
}

func TestRemoteSessionEgressAlertsAndWindowClassification(t *testing.T) {
	h := newRuleHarness(t, "172.16.50.135")
	engine := newUserTransferEngine(h.repo, h.ops)
	ctx := context.Background()

	h.add(h.base, v1.EventKindRemoteEgress, map[string]string{
		"session_id": "ssh-session-1", "protocol": "ssh",
		"remote_ip": "203.0.113.20", "remote_port": "51515",
		"program": "sshd", "process": "/usr/sbin/sshd", "account": "alice",
		"bytes_out_delta": "2048", "bytes_out_total": "4096",
		"file_name": "report.txt", "file_size_bytes": "7873",
		"transfer_args":           `["/usr/bin/tar","-cf","-","/data/project/rtl"]`,
		"file_transfer_confirmed": "true", "transfer_process": "sftp-server",
		"audit_level": "file_transfer_confirmed", "content_visibility": "unsupported",
	})
	alerts, err := engine.Evaluate(ctx, h.base)
	if err != nil {
		t.Fatal(err)
	}
	var ssh store.Alert
	for _, alert := range alerts {
		if alert.Kind == "remote_session_egress" {
			ssh = alert
		}
	}
	if ssh.DestinationIP != "203.0.113.20" || ssh.DestinationPort != 22 ||
		ssh.Evidence["remote_port"] != 51515 ||
		ssh.ProgramName != "sshd" || ssh.Actor != "alice" || ssh.Process != "/usr/sbin/sshd" {
		t.Fatalf("ssh alert fields = %#v", ssh)
	}
	if ssh.Evidence["file_name"] != "report.txt" || fmt.Sprint(ssh.Evidence["file_size_bytes"]) != "7873" ||
		ssh.Evidence["transfer_args"] != `["/usr/bin/tar","-cf","-","/data/project/rtl"]` ||
		!strings.Contains(ssh.Message, "report.txt") || !strings.Contains(ssh.Message, "7.7 KiB") {
		t.Fatalf("SSH file or command metadata missing from alert: %#v", ssh)
	}

	// A subsequent sample for the same session updates the same alert without
	// losing the original session identity.
	h.add(h.base.Add(30*time.Second), v1.EventKindRemoteEgress, map[string]string{
		"session_id": "ssh-session-1", "protocol": "ssh",
		"remote_ip": "203.0.113.20", "remote_port": "51515",
		"program": "sshd", "bytes_out_delta": "4096", "bytes_out_total": "8192",
		"file_transfer_confirmed": "true", "transfer_process": "sftp-server",
	})
	alerts, err = engine.Evaluate(ctx, h.base.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].DedupeKey != ssh.DedupeKey {
		t.Fatalf("session alert did not aggregate: %#v", alerts)
	}

	h.add(h.base.Add(time.Minute), v1.EventKindRemoteEgress, map[string]string{
		"session_id": "rdp-session-1", "protocol": "rdp",
		"remote_ip": "198.51.100.77", "remote_port": "44777",
		"program": "xrdp", "process": "/usr/sbin/xrdp", "account": "bob",
		"bytes_out_delta": "2097152", "bytes_out_total": "8388608",
		"content_visibility": "unsupported",
	})
	alerts, err = engine.Evaluate(ctx, h.base.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, alert := range alerts {
		if alert.Kind == "remote_session_egress" && alert.DestinationIP == "198.51.100.77" {
			t.Fatalf("unconfirmed RDP screen traffic produced a file-transfer alert: %#v", alert)
		}
	}
}

func TestInboundRsyncUploadDoesNotCreateReturnAlert(t *testing.T) {
	h := newRuleHarness(t, "172.16.50.131")
	engine := newUserTransferEngine(h.repo, h.ops)
	attrs := map[string]string{
		"session_id": "rsync-upload", "protocol": "ssh",
		"remote_ip": "172.16.10.253", "remote_port": "60022",
		"account": "chenang", "bytes_out_delta": "14544",
		"file_transfer_confirmed": "true", "transfer_process": "rsync",
		"transfer_args": `["rsync","--server","-logDtpr",".","/data/destination"]`,
	}
	h.add(h.base, v1.EventKindRemoteEgress, attrs)
	alerts, err := engine.Evaluate(context.Background(), h.base)
	if err != nil {
		t.Fatal(err)
	}
	for _, alert := range alerts {
		if alert.Kind == "remote_session_egress" {
			t.Fatalf("inbound rsync upload produced return alert: %#v", alert)
		}
	}
}

func TestConfirmedRDPFileReturnProducesHighAlert(t *testing.T) {
	h := newRuleHarness(t, "172.16.50.135")
	engine := newUserTransferEngine(h.repo, h.ops)
	ctx := context.Background()
	baseAttrs := map[string]string{
		"session_id": "rdp-display-10-pid-128042", "protocol": "rdp",
		"remote_ip": "172.16.10.253", "remote_port": "62534", "local_port": "3389",
		"program_name": "xrdp-chansrv", "account": "linyiyao",
		"file_transfer_confirmed": "true", "transfer_process": "xrdp-chansrv",
		"transfer_direction": "server_to_client", "transfer_evidence": "xrdp_chansrv_file_transfer_log",
		"audit_level": "file_transfer_confirmed", "content_visibility": "unsupported",
		"rdp_display": "10", "remote_computer": "tri-mac-006",
	}
	first := cloneStringMap(baseAttrs)
	first["file_name"] = "123.txt"
	first["source_path"] = "/home/linyiyao/桌面/123.txt"
	first["observed_at"] = "2026-12-17T09:44:08.751Z"
	h.add(h.base, v1.EventKindRemoteEgress, first)
	alerts, err := engine.Evaluate(ctx, h.base)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 {
		t.Fatalf("RDP transfer alerts = %#v", alerts)
	}
	alert := alerts[0]
	if alert.Kind != "remote_session_egress" || alert.Severity != "high" ||
		alert.Title != "File transfer returned through remote RDP session" ||
		alert.Actor != "linyiyao" || alert.DestinationIP != "172.16.10.253" ||
		alert.DestinationPort != 3389 || alert.Evidence["file_name"] != "123.txt" ||
		alert.Evidence["source_path"] != "/home/linyiyao/桌面/123.txt" ||
		alert.Evidence["transfer_process"] != "xrdp-chansrv" ||
		alert.Evidence["remote_computer"] != "tri-mac-006" {
		t.Fatalf("RDP alert = %#v", alert)
	}
	second := cloneStringMap(baseAttrs)
	second["file_name"] = "123(复件).txt"
	second["source_path"] = "/home/linyiyao/桌面/123(复件).txt"
	second["observed_at"] = "2026-12-17T09:45:06.724Z"
	h.add(h.base.Add(time.Second), v1.EventKindRemoteEgress, second)
	alerts, err = engine.Evaluate(ctx, h.base.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].ID != alert.ID || alerts[0].OccurrenceCount != 2 ||
		alerts[0].Evidence["file_name"] != "123(复件).txt" {
		t.Fatalf("RDP alert did not aggregate deterministically: %#v", alerts)
	}
	names, ok := alerts[0].Evidence["file_names"].([]string)
	if !ok || len(names) != 2 || names[0] != "123.txt" || names[1] != "123(复件).txt" {
		t.Fatalf("RDP alert file history = %#v", alerts[0].Evidence["file_names"])
	}
}

func cloneStringMap(input map[string]string) map[string]string {
	out := make(map[string]string, len(input))
	for key, value := range input {
		out[key] = value
	}
	return out
}

func TestProcessWhitelistDoesNotSuppressRemoteSessionReturnTraffic(t *testing.T) {
	h := newRuleHarness(t, "172.16.50.135")
	engine := newUserTransferEngine(h.repo, h.ops)
	h.add(h.base, v1.EventKindRemoteEgress, map[string]string{
		"session_id": "chronyd-remote", "protocol": "ssh",
		"remote_ip": "199.232.161.91", "remote_port": "51515",
		"program": "sshd", "process": "/usr/sbin/chronyd", "account": "alice",
		"bytes_out_delta": "2048", "bytes_out_total": "4096",
		"file_transfer_confirmed": "true", "transfer_process": "sftp-server",
		"audit_level": "file_transfer_confirmed", "content_visibility": "unsupported",
	})
	alerts, err := engine.Evaluate(context.Background(), h.base)
	if err != nil {
		t.Fatal(err)
	}
	if alert, ok := alertKinds(alerts)["remote_session_egress"]; !ok ||
		alert.Process != "/usr/sbin/chronyd" || alert.DestinationIP != "199.232.161.91" {
		t.Fatalf("whitelisted process suppressed remote-session alert: %#v", alerts)
	}
}

func TestRemoteSessionInternalClientRequiresByteThreshold(t *testing.T) {
	h := newRuleHarness(t, "172.16.50.135")
	ctx := context.Background()
	if _, err := h.repo.CreateDestinationRule(ctx, store.DestinationRule{
		RuleType: "cidr", Value: "10.1.1.0/24", Label: "vpn", Reason: "test",
		CreatedBy: "admin", CreatedAt: h.base,
	}); err != nil {
		t.Fatal(err)
	}
	engine := newUserTransferEngine(h.repo, h.ops)
	h.add(h.base, v1.EventKindRemoteEgress, map[string]string{
		"session_id": "sftp-internal", "protocol": "ssh", "remote_ip": "10.1.1.25", "remote_port": "41000",
		"program": "sshd", "bytes_out_delta": "524288",
		"file_transfer_confirmed": "true", "transfer_process": "sftp-server",
	})
	alerts, err := engine.Evaluate(ctx, h.base)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 0 {
		t.Fatalf("sub-threshold internal traffic alerted: %#v", alerts)
	}
	h.add(h.base.Add(30*time.Second), v1.EventKindRemoteEgress, map[string]string{
		"session_id": "sftp-internal", "protocol": "ssh", "remote_ip": "10.1.1.25", "remote_port": "41000",
		"program": "sshd", "bytes_out_delta": "2097152",
		"file_transfer_confirmed": "true", "transfer_process": "sftp-server",
	})
	alerts, err = engine.Evaluate(ctx, h.base.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].Severity != "medium" ||
		alerts[0].Evidence["classification"] != "internal" {
		t.Fatalf("threshold internal alert = %#v", alerts)
	}
}

func newRuleHarness(t *testing.T, registeredIP string) *ruleHarness {
	t.Helper()
	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	repo := store.NewMemoryStore()
	ops := store.NewMemoryOps()
	deviceID := "0190f5be-6c00-7000-8000-000000000001"
	if err := repo.CreateEnrollmentToken(t.Context(), store.EnrollmentToken{
		TokenHash: "rule-token", Label: "rule-test", CreatedBy: "admin",
		ExpiresAt: base.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.EnrollDevice(t.Context(), "rule-token", store.Device{
		ID: deviceID, Hostname: "rule-host", IP: registeredIP, AgentVersion: "0.2.1",
		PublicKeyPEM: "key", CertificateFingerprint: "fingerprint", EnrolledAt: base,
	}, base); err != nil {
		t.Fatal(err)
	}
	return &ruleHarness{t: t, repo: repo, ops: ops, deviceID: deviceID, base: base}
}

func (h *ruleHarness) add(collectedAt time.Time, kind v1.EventKind, attrs map[string]string) {
	h.t.Helper()
	h.addWithHost(collectedAt, kind, attrs, "172.16.50.135")
}

func (h *ruleHarness) addWithHost(collectedAt time.Time, kind v1.EventKind, attrs map[string]string, ip string) {
	h.t.Helper()
	h.seq++
	event := v1.Event{
		ID:            fmt.Sprintf("0190f5be-6c00-7000-8000-%012d", h.seq),
		SchemaVersion: v1.SchemaVersion, DeviceID: h.deviceID, Sequence: h.seq,
		CollectedAt: collectedAt, ClockTrust: v1.ClockTrustReliable, Kind: kind,
		Host: v1.Host{Hostname: "rule-host", IP: ip}, Attributes: attrs,
	}
	hash, err := v1.ChainHash(h.prevHash, []v1.Event{event})
	if err != nil {
		h.t.Fatal(err)
	}
	batch := v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: fmt.Sprintf("rule-batch-%d", h.seq),
		DeviceID: h.deviceID, PrevChainHash: h.prevHash, BatchHash: hash,
		Signature: "test", Events: []v1.Event{event},
	}
	if _, err := h.repo.AcceptBatch(h.t.Context(), h.deviceID, batch, collectedAt); err != nil {
		h.t.Fatal(err)
	}
	h.prevHash = hash
}

func newRuleEngine(repo *store.MemoryStore, ops *store.MemoryOps) *Engine {
	return New(repo, ops, Config{
		Interval: time.Minute, OfflineAfter: 15 * time.Minute,
		CertificateWindow: time.Hour, QueueWarning: 80,
		AggregationWindow: 5 * time.Minute, JobLookback: 24 * time.Hour,
		SystemChangeAlerts: true, RemoteSessionBytes: DefaultRemoteSessionBytes,
	})
}

func alertKinds(alerts []store.Alert) map[string]store.Alert {
	out := make(map[string]store.Alert)
	for _, alert := range alerts {
		out[alert.Kind] = alert
	}
	return out
}

func TestInventoryBaselinesAndChanges(t *testing.T) {
	h := newRuleHarness(t, "172.16.50.135")
	engine := newRuleEngine(h.repo, h.ops)
	ctx := context.Background()

	h.add(h.base, v1.EventKindInventorySudo, map[string]string{
		"uid_zero_accounts": "root", "sudo_members": "user",
		"sudoers_files": "2", "sudoers_digest": "digest-one",
	})
	h.add(h.base, v1.EventKindInventoryFW, map[string]string{
		"service_active": "active", "zone": "public", "target": "default",
		"services": "ssh", "ports": "22/tcp", "rich_rule_count": "0",
		"rule_engine": "firewalld", "rule_count": "3", "rule_digest": "digest-one",
		"listen_ports": "127.0.0.1:8000",
	})
	initial, err := engine.Evaluate(ctx, h.base)
	if err != nil {
		t.Fatal(err)
	}
	if len(initial) != 0 {
		t.Fatalf("baseline produced alerts: %#v", initial)
	}

	h.add(h.base.Add(time.Minute), v1.EventKindInventorySudo, map[string]string{
		"uid_zero_accounts": "root", "sudo_members": "user,alice",
		"sudoers_files": "3", "sudoers_digest": "digest-two",
	})
	h.add(h.base.Add(time.Minute), v1.EventKindInventoryFW, map[string]string{
		"service_active": "active", "zone": "public", "target": "default",
		"services": "ssh,http", "ports": "22/tcp,8443/tcp", "rich_rule_count": "0",
		"rule_engine": "firewalld", "rule_count": "4", "rule_digest": "digest-two",
		"listen_ports": "127.0.0.1:8000,0.0.0.0:9000",
	})
	changed, err := engine.Evaluate(ctx, h.base.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	kinds := alertKinds(changed)
	for _, kind := range []string{"root_equivalent_added", "sudoers_changed", "firewall_changed", "firewall_port_opened", "listening_port_added"} {
		if _, ok := kinds[kind]; !ok {
			t.Fatalf("missing alert %q in %#v", kind, changed)
		}
	}
	if got := kinds["root_equivalent_added"].Evidence["added"]; fmt.Sprint(got) != "[alice]" {
		t.Fatalf("added evidence = %#v", got)
	}
	if got := kinds["firewall_port_opened"].Evidence["new_ports"]; fmt.Sprint(got) != "[8443/tcp]" {
		t.Fatalf("new port evidence = %#v", got)
	}

	// Repeating the same state produces no new alerts.
	h.add(h.base.Add(2*time.Minute), v1.EventKindInventorySudo, map[string]string{
		"uid_zero_accounts": "root", "sudo_members": "user,alice",
		"sudoers_files": "3", "sudoers_digest": "digest-two",
	})
	h.add(h.base.Add(2*time.Minute), v1.EventKindInventoryFW, map[string]string{
		"service_active": "active", "zone": "public", "target": "default",
		"services": "ssh,http", "ports": "22/tcp,8443/tcp", "rich_rule_count": "0",
		"rule_engine": "firewalld", "rule_count": "4", "rule_digest": "digest-two",
		"listen_ports": "127.0.0.1:8000,0.0.0.0:9000",
	})
	repeated, err := engine.Evaluate(ctx, h.base.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(repeated) != 0 {
		t.Fatalf("unchanged state produced alerts: %#v", repeated)
	}
}

func TestPatchStateIsDisplayOnly(t *testing.T) {
	h := newRuleHarness(t, "172.16.50.135")
	h.add(h.base, v1.EventKindInventoryPatch, map[string]string{"installed_packages": "100", "available_updates": "1"})
	alerts, err := newRuleEngine(h.repo, h.ops).Evaluate(context.Background(), h.base)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 0 {
		t.Fatalf("patch inventory generated alerts: %#v", alerts)
	}
}

func TestQueueThresholdAndDroppedEvents(t *testing.T) {
	h := newRuleHarness(t, "172.16.50.135")
	engine := newRuleEngine(h.repo, h.ops)
	ctx := context.Background()
	h.add(h.base, v1.EventKindClientHeartbeat, map[string]string{
		"spool_bytes": "79", "spool_max_bytes": "100", "spool_dropped_events": "0",
	})
	if alerts, err := engine.Evaluate(ctx, h.base); err != nil || len(alerts) != 0 {
		t.Fatalf("below threshold: alerts=%#v err=%v", alerts, err)
	}
	h.add(h.base.Add(time.Minute), v1.EventKindClientHeartbeat, map[string]string{
		"spool_bytes": "80", "spool_max_bytes": "100",
	})
	atThreshold, err := engine.Evaluate(ctx, h.base.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if alert, ok := alertKinds(atThreshold)["client_queue_high"]; !ok || alert.Severity != "high" {
		t.Fatalf("threshold alert = %#v", atThreshold)
	}
	h.add(h.base.Add(2*time.Minute), v1.EventKindClientHeartbeat, map[string]string{
		"spool_bytes": "90", "spool_max_bytes": "100",
		"spool_dropped_events": "3", "spool_dropped_high": "1", "spool_dropped_low": "2",
		"spool_oldest_dropped_at": h.base.Add(time.Minute).Format(time.RFC3339),
	})
	dropped, err := engine.Evaluate(ctx, h.base.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	kinds := alertKinds(dropped)
	if _, ok := kinds["client_queue_dropped"]; !ok {
		t.Fatalf("missing dropped alert: %#v", dropped)
	} else {
		evidence := kinds["client_queue_dropped"].Evidence
		if evidence["dropped_events"] != int64(3) || evidence["dropped_high"] != int64(1) ||
			evidence["dropped_low"] != int64(2) {
			t.Fatalf("dropped alert evidence = %#v", evidence)
		}
	}
	high, err := h.repo.ListAlerts(ctx, "open", 20)
	if err != nil {
		t.Fatal(err)
	}
	occurrences := 0
	for _, alert := range high {
		if alert.Kind == "client_queue_high" {
			occurrences = int(alert.OccurrenceCount)
		}
	}
	if occurrences != 1 {
		t.Fatalf("continuous threshold occurrence_count = %d, want 1", occurrences)
	}
	h.add(h.base.Add(3*time.Minute), v1.EventKindClientHeartbeat, map[string]string{
		"spool_bytes": "10", "spool_max_bytes": "100", "spool_corrupt_entries": "2",
	})
	corrupt, err := engine.Evaluate(ctx, h.base.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	corruptAlert, ok := alertKinds(corrupt)["client_spool_corrupt"]
	if !ok || corruptAlert.Severity != "critical" || corruptAlert.Evidence["corrupt_entries"] != int64(2) {
		t.Fatalf("corrupt spool alert = %#v", corrupt)
	}
}

func TestOfflineBoundaryAndClosedSuppression(t *testing.T) {
	h := newRuleHarness(t, "172.16.50.135")
	engine := newRuleEngine(h.repo, h.ops)
	ctx := context.Background()
	if alerts, err := engine.Evaluate(ctx, h.base.Add(15*time.Minute)); err != nil || len(alerts) != 0 {
		t.Fatalf("exact offline boundary: alerts=%#v err=%v", alerts, err)
	}
	alerts, err := engine.Evaluate(ctx, h.base.Add(15*time.Minute+time.Second))
	if err != nil {
		t.Fatal(err)
	}
	offline, ok := alertKinds(alerts)["client_offline"]
	if !ok {
		t.Fatalf("missing offline alert: %#v", alerts)
	}
	if _, err := h.repo.CloseAlert(ctx, offline.ID, "admin", "maintenance", h.base.Add(15*time.Minute+2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Evaluate(ctx, h.base.Add(16*time.Minute)); err != nil {
		t.Fatal(err)
	}
	open, err := h.repo.ListAlerts(ctx, "open", 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, alert := range open {
		if alert.Kind == "client_offline" {
			t.Fatal("closed offline alert reopened inside aggregation window")
		}
	}
	if _, err := engine.Evaluate(ctx, h.base.Add(21*time.Minute)); err != nil {
		t.Fatal(err)
	}
	open, _ = h.repo.ListAlerts(ctx, "open", 20)
	found := false
	for _, alert := range open {
		if alert.Kind == "client_offline" {
			found = true
		}
	}
	if !found {
		t.Fatal("offline condition did not reopen after aggregation window")
	}
}

func TestCertificateExpiryBoundary(t *testing.T) {
	h := newRuleHarness(t, "172.16.50.135")
	engine := newRuleEngine(h.repo, h.ops)
	engine.cfg.CertificateWindow = 30 * 24 * time.Hour
	ctx := context.Background()
	h.add(h.base, v1.EventKindClientHeartbeat, map[string]string{
		"certificate_not_after": h.base.Add(30 * 24 * time.Hour).Format(time.RFC3339),
	})
	if alerts, err := engine.Evaluate(ctx, h.base); err != nil || len(alerts) != 0 {
		t.Fatalf("exactly 30 days remaining: alerts=%#v err=%v", alerts, err)
	}
	alerts, err := engine.Evaluate(ctx, h.base.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := alertKinds(alerts)["client_certificate_expiring"]; !ok {
		t.Fatalf("missing certificate expiry alert: %#v", alerts)
	}
}

func TestCertificateExpiryUsesRenewedCertificateTime(t *testing.T) {
	h := newRuleHarness(t, "172.16.50.135")
	engine := newRuleEngine(h.repo, h.ops)
	engine.cfg.CertificateWindow = 30 * 24 * time.Hour
	ctx := context.Background()
	h.add(h.base, v1.EventKindClientHeartbeat, map[string]string{
		"certificate_not_after": h.base.Add(90 * 24 * time.Hour).Format(time.RFC3339),
	})
	alerts, err := engine.Evaluate(ctx, h.base)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := alertKinds(alerts)["client_certificate_expiring"]; ok {
		t.Fatalf("fresh renewed certificate produced expiry alert: %#v", alerts)
	}
}

func TestSudoAddedAndRemovedProduceIndependentAlerts(t *testing.T) {
	h := newRuleHarness(t, "172.16.50.135")
	engine := newRuleEngine(h.repo, h.ops)
	ctx := context.Background()
	h.add(h.base, v1.EventKindInventorySudo, map[string]string{
		"uid_zero_accounts": "root", "sudo_members": "user",
		"sudoers_files": "2", "sudoers_digest": "one",
	})
	if _, err := engine.Evaluate(ctx, h.base); err != nil {
		t.Fatal(err)
	}
	h.add(h.base.Add(time.Minute), v1.EventKindInventorySudo, map[string]string{
		"uid_zero_accounts": "root", "sudo_members": "alice",
		"sudoers_files": "2", "sudoers_digest": "one",
	})
	alerts, err := engine.Evaluate(ctx, h.base.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	kinds := alertKinds(alerts)
	if _, ok := kinds["root_equivalent_added"]; !ok {
		t.Fatalf("missing add alert: %#v", alerts)
	}
	if _, ok := kinds["sudo_accounts_changed"]; !ok {
		t.Fatalf("missing remove alert: %#v", alerts)
	}
}

func TestFirewallDigestChangeAlertsWithUnchangedCounts(t *testing.T) {
	h := newRuleHarness(t, "172.16.50.135")
	engine := newRuleEngine(h.repo, h.ops)
	ctx := context.Background()
	base := map[string]string{
		"service_active": "active", "zone": "public", "target": "default",
		"services": "ssh", "ports": "22/tcp", "rich_rule_count": "0",
		"rule_engine": "firewalld", "rule_count": "3", "rule_digest": "digest-one",
		"listen_ports": "0.0.0.0:22",
	}
	h.add(h.base, v1.EventKindInventoryFW, base)
	if _, err := engine.Evaluate(ctx, h.base); err != nil {
		t.Fatal(err)
	}
	changed := make(map[string]string, len(base))
	for key, value := range base {
		changed[key] = value
	}
	changed["rule_digest"] = "digest-two"
	h.add(h.base.Add(time.Minute), v1.EventKindInventoryFW, changed)
	alerts, err := engine.Evaluate(ctx, h.base.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := alertKinds(alerts)["firewall_changed"]; !ok {
		t.Fatalf("digest-only firewall change did not alert: %#v", alerts)
	}
}

func TestIPMismatchDeduplication(t *testing.T) {
	h := newRuleHarness(t, "172.16.50.135")
	h.addWithHost(h.base, v1.EventKindClientHeartbeat, map[string]string{"queue_usage_percent": "1"}, "172.16.50.136")
	engine := newRuleEngine(h.repo, h.ops)
	ctx := context.Background()
	alerts, err := engine.Evaluate(ctx, h.base)
	if err != nil {
		t.Fatal(err)
	}
	mismatch, ok := alertKinds(alerts)["asset_ip_mismatch"]
	if !ok || mismatch.Severity != "high" {
		t.Fatalf("mismatch alert = %#v", alerts)
	}
	if mismatch.Evidence["registered_ip"] != "172.16.50.135" || mismatch.Evidence["observed_ip"] != "172.16.50.136" {
		t.Fatalf("mismatch evidence = %#v", mismatch.Evidence)
	}
	second, err := engine.Evaluate(ctx, h.base.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	mismatch2, ok := alertKinds(second)["asset_ip_mismatch"]
	if !ok || mismatch2.ID != mismatch.ID || mismatch2.OccurrenceCount != mismatch.OccurrenceCount {
		t.Fatalf("mismatch was not deduplicated: first=%#v second=%#v", mismatch, mismatch2)
	}
}

func TestBackgroundJobFailuresAndCredentialClassification(t *testing.T) {
	h := newRuleHarness(t, "172.16.50.135")
	engine := newRuleEngine(h.repo, h.ops)
	ctx := context.Background()
	now := h.base
	finished := now
	if err := h.ops.CreateScanRun(ctx, store.ScanRun{
		ID: "0190f5be-6c00-7000-8000-000000000101", ScopeCIDR: "172.16.50.0/24",
		Status: "failed", RequestedBy: "admin", Error: "timeout", CreatedAt: now, FinishedAt: &finished,
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.ops.CreateDeployment(ctx, store.DeploymentJob{
		ID: "0190f5be-6c00-7000-8000-000000000102", Host: "172.16.50.135", Username: "deployer",
		Status: "failed", Phase: "auth", Error: "unable to authenticate: password=hunter2 permission denied",
		CreatedBy: "admin", CreatedAt: now, FinishedAt: &finished,
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.ops.CreateDeployment(ctx, store.DeploymentJob{
		ID: "0190f5be-6c00-7000-8000-000000000103", Host: "172.16.50.136", Username: "deployer",
		Status: "failed", Phase: "connect", Error: "SSH host key did not match confirmed fingerprint",
		CreatedBy: "admin", CreatedAt: now, FinishedAt: &finished,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.repo.SaveArchiveRun(ctx, store.ArchiveRun{
		StartedAt: now, FinishedAt: &finished, Status: "failed", Error: "disk readback failed",
	}); err != nil {
		t.Fatal(err)
	}
	alerts, err := engine.Evaluate(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	kinds := alertKinds(alerts)
	for _, kind := range []string{"scan_job_failed", "admin_credential_failure", "host_key_mismatch", "archive_job_failed"} {
		if _, ok := kinds[kind]; !ok {
			t.Fatalf("missing %q in %#v", kind, alerts)
		}
	}
	if kinds["admin_credential_failure"].Severity != "critical" {
		t.Fatalf("credential failure severity = %s", kinds["admin_credential_failure"].Severity)
	}
	for _, alert := range alerts {
		for _, value := range alert.Evidence {
			if strings.Contains(fmt.Sprint(value), "hunter2") {
				t.Fatalf("secret-like content leaked into alert evidence: %#v", alert)
			}
		}
	}
}
