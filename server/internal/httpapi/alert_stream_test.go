package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/store"
)

func TestAlertStreamReturnsRawEventsWithProxyDomainLinkage(t *testing.T) {
	env := newTestEnv(t)
	sourceID, _ := enrollGatewayForTest(t, env, store.DeviceRoleAgent, "source-132", "172.16.50.132")
	gatewayID, _ := enrollGatewayForTest(t, env, store.DeviceRoleGateway, "squid-253", "172.16.10.253")
	now := env.now
	network := func(id string, sequence uint64, at time.Time, domain string) v1.Event {
		return v1.Event{
			ID: id, SchemaVersion: v1.SchemaVersion, DeviceID: sourceID,
			Sequence: sequence, CollectedAt: at, ClockTrust: v1.ClockTrustReliable,
			Kind: v1.EventKindNetworkConnect, Host: v1.Host{Hostname: "source-132", IP: "172.16.50.132"},
			Actor:   &v1.Actor{UID: 1423602105, Username: "wangxinyao", AccountSource: "ad"},
			Process: &v1.Process{PID: 2358969, Executable: "/home/wangxinyao/.local/opt/antigravity/agy"},
			Flow: &v1.Flow{
				SourceIP: "172.16.50.132", DestinationIP: "172.16.10.253", DestinationPort: 3129,
				Protocol: "tcp", Domain: domain, DomainSource: "proxy_connect",
				DomainVisibility: v1.VisibilityKnown, ViaProxy: true,
			},
			Attributes: map[string]string{"source": "ebpf_connect", "domain_enrichment": "proxy_connect"},
		}
	}
	known := network("0190f5be-6c00-7000-8000-000000010001", 1, now.Add(-2*time.Second), "daily-cloudcode-pa.googleapis.com")
	unknown := network("0190f5be-6c00-7000-8000-000000010002", 2, now.Add(-time.Second), "")
	unknown.Flow.DomainSource = ""
	unknown.Flow.DomainVisibility = v1.VisibilityUnknown
	rdp := v1.Event{
		ID: "0190f5be-6c00-7000-8000-000000010003", SchemaVersion: v1.SchemaVersion,
		DeviceID: sourceID, Sequence: 3, CollectedAt: now, ClockTrust: v1.ClockTrustReliable,
		Kind: v1.EventKindRemoteEgress, Host: v1.Host{Hostname: "source-132", IP: "172.16.50.132"},
		Actor:   &v1.Actor{UID: 1423602105, Username: "wangxinyao", AccountSource: "ad"},
		Process: &v1.Process{PID: 128042, Executable: "/usr/sbin/xrdp-chansrv"},
		Attributes: map[string]string{
			"file_transfer_confirmed": "true", "transfer_process": "xrdp-chansrv",
			"protocol": "rdp", "transfer_direction": "server_to_client",
			"file_name": "source.zip", "source_path": "/home/wangxinyao/source.zip",
			"remote_ip": "172.16.10.253", "remote_port": "62534", "remote_computer": "tri-mac-006",
		},
	}
	chronyd := v1.Event{
		ID: "0190f5be-6c00-7000-8000-000000010004", SchemaVersion: v1.SchemaVersion,
		DeviceID: sourceID, Sequence: 4, CollectedAt: now.Add(time.Second), ClockTrust: v1.ClockTrustReliable,
		Kind: v1.EventKindNetworkConnect, Host: v1.Host{Hostname: "source-132", IP: "172.16.50.132"},
		Process: &v1.Process{PID: 777, Executable: "/usr/sbin/chronyd"},
		Flow: &v1.Flow{
			SourceIP: "172.16.50.132", DestinationIP: "162.159.200.1", DestinationPort: 123,
			Protocol: "udp", DomainVisibility: v1.VisibilityUnknown,
		},
	}
	failedTCP := v1.Event{
		ID: "0190f5be-6c00-7000-8000-000000010005", SchemaVersion: v1.SchemaVersion,
		DeviceID: sourceID, Sequence: 5, CollectedAt: now.Add(2 * time.Second), ClockTrust: v1.ClockTrustReliable,
		Kind: v1.EventKindNetworkConnect, Host: v1.Host{Hostname: "source-132", IP: "172.16.50.132"},
		Actor:   &v1.Actor{UID: 1423602105, Username: "wangxinyao", AccountSource: "ad"},
		Process: &v1.Process{PID: 9001, Executable: "/usr/lib64/firefox/firefox"},
		Flow: &v1.Flow{
			SourceIP: "172.16.50.132", DestinationIP: "203.0.113.77", DestinationPort: 443,
			Protocol: "tcp", DomainVisibility: v1.VisibilityUnknown,
		},
		Attributes: map[string]string{"source": "ebpf_connect", "socket_state": "02"},
	}
	events := []v1.Event{known, unknown, rdp, chronyd, failedTCP}
	hash, err := v1.ChainHash("", events)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.AcceptBatch(t.Context(), sourceID, v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "0190f5be-6c00-7000-8000-000000010101",
		DeviceID: sourceID, BatchHash: hash, Signature: "test", Events: events,
	}, now); err != nil {
		t.Fatal(err)
	}
	dailySummary := v1.GatewaySummary{
		ID: "0190f5be-6c00-7000-8000-000000020001", CollectedAt: now.Add(-2 * time.Second),
		SourceIP: "172.16.50.132", DestinationDomain: "daily-cloudcode-pa.googleapis.com",
		DestinationPort: 443, Protocol: "tcp", Action: v1.GatewayActionAllowed,
	}
	playSummary := v1.GatewaySummary{
		ID: "0190f5be-6c00-7000-8000-000000020002", CollectedAt: now.Add(-time.Second),
		SourceIP: "172.16.50.132", DestinationDomain: "play.googleapis.com",
		DestinationPort: 443, Protocol: "tcp", Action: v1.GatewayActionBlocked,
	}
	summaries := []v1.GatewaySummary{dailySummary, playSummary}
	gatewayHash, err := v1.GatewayChainHash("", summaries)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.AcceptGatewayBatch(t.Context(), gatewayID, v1.GatewayBatch{
		SchemaVersion: v1.GatewaySchemaVersion, BatchID: "0190f5be-6c00-7000-8000-000000020101",
		GatewayID: gatewayID, BatchHash: gatewayHash, Signature: "test",
		Summaries: summaries,
	}, now); err != nil {
		t.Fatal(err)
	}

	cookie := env.login(t)
	resp := perform(t, env.admin, http.MethodGet, "/api/v1/alerts/stream?limit=200", nil,
		map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("alert stream status = %d", resp.StatusCode)
	}
	var body struct {
		Items []alertStreamItem `json:"items"`
		Count int               `json:"count"`
		Limit int               `json:"limit"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Count != 3 || body.Limit != 200 || len(body.Items) != 3 {
		t.Fatalf("stream body = %#v", body)
	}
	if body.Items[0].Kind != "remote_session_egress" || body.Items[0].Severity != "high" ||
		body.Items[0].Evidence["file_name"] != "source.zip" {
		t.Fatalf("RDP stream item = %#v", body.Items[0])
	}
	if body.Items[1].DestinationDomain != "" ||
		body.Items[1].Evidence["decision_basis"] != "observed_only" ||
		body.Items[1].Evidence["gateway_correlation"] != "source_ip_time_only" {
		t.Fatalf("unresolved proxy stream item = %#v", body.Items[1])
	}
	domains, ok := body.Items[1].Evidence["proxy_domains"].([]any)
	if !ok || len(domains) != 1 || domains[0] != "play.googleapis.com" {
		t.Fatalf("gateway correlated domains = %#v", body.Items[1].Evidence["proxy_domains"])
	}
	if body.Items[2].DestinationDomain != "daily-cloudcode-pa.googleapis.com" ||
		body.Items[2].Severity != "medium" ||
		body.Items[2].Evidence["decision_basis"] != "observed_only" ||
		body.Items[2].Evidence["gateway_action"] != "allowed" ||
		body.Items[2].Evidence["gateway_correlation"] != "source_ip_time_domain" {
		t.Fatalf("resolved proxy stream item = %#v", body.Items[2])
	}

	// Current destination rules are re-applied at read time, so a newly added
	// bare domain whitelist immediately hides previously stored occurrences
	// for that domain and all of its subdomains.
	if _, err := env.store.CreateDestinationRule(t.Context(), store.DestinationRule{
		RuleType: "domain", Value: "googleapis.com", Reason: "test whitelist",
		CreatedBy: "admin", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	resp = perform(t, env.admin, http.MethodGet, "/api/v1/alerts/stream?limit=200", nil,
		map[string]string{"Cookie": cookie})
	body.Items = nil
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Count != 1 || len(body.Items) != 1 || body.Items[0].Kind != "remote_session_egress" {
		t.Fatalf("whitelisted proxy domain still displayed: %#v", body)
	}
	for _, item := range body.Items {
		if item.DestinationDomain == "daily-cloudcode-pa.googleapis.com" {
			t.Fatalf("whitelisted domain remained in stream: %#v", item)
		}
	}
}

func TestAlertStreamCapsAt200NewestItems(t *testing.T) {
	env := newTestEnv(t)
	deviceID, _ := enrollGatewayForTest(t, env, store.DeviceRoleAgent, "source", "172.16.50.135")
	events := make([]v1.Event, 0, 205)
	for index := 0; index < 205; index++ {
		events = append(events, v1.Event{
			ID:            fmt.Sprintf("0190f5be-6c00-7000-8000-%012d", index+1),
			SchemaVersion: v1.SchemaVersion, DeviceID: deviceID, Sequence: uint64(index + 1),
			CollectedAt: env.now.Add(time.Duration(index) * time.Millisecond),
			ClockTrust:  v1.ClockTrustReliable, Kind: v1.EventKindClientDegraded,
			Host:       v1.Host{Hostname: "source", IP: "172.16.50.135"},
			Attributes: map[string]string{"reasons": fmt.Sprintf("test-%d", index)},
		})
	}
	hash, err := v1.ChainHash("", events)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.AcceptBatch(t.Context(), deviceID, v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "0190f5be-6c00-7000-8000-000000030101",
		DeviceID: deviceID, BatchHash: hash, Signature: "test", Events: events,
	}, env.now); err != nil {
		t.Fatal(err)
	}
	cookie := env.login(t)
	resp := perform(t, env.admin, http.MethodGet, "/api/v1/alerts/stream?limit=999", nil,
		map[string]string{"Cookie": cookie})
	var body struct {
		Items []alertStreamItem `json:"items"`
		Count int               `json:"count"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Count != 200 || len(body.Items) != 200 {
		t.Fatalf("stream count = %d len=%d, want 200", body.Count, len(body.Items))
	}
	if body.Items[0].Evidence["reasons"] != "test-204" || body.Items[199].Evidence["reasons"] != "test-5" {
		t.Fatalf("stream order = first %v last %v", body.Items[0].Evidence["reasons"], body.Items[199].Evidence["reasons"])
	}
}

func TestAlertStreamIsNotStarvedByInternalNetworkFlood(t *testing.T) {
	env := newTestEnv(t)
	deviceID, _ := enrollGatewayForTest(t, env, store.DeviceRoleAgent, "demo-source", "203.0.113.50")
	if _, err := env.store.CreateDestinationRule(t.Context(), store.DestinationRule{
		RuleType: "cidr", Value: "172.16.0.0/16", Reason: "internal network",
		CreatedBy: "admin", CreatedAt: env.now,
	}); err != nil {
		t.Fatal(err)
	}
	events := []v1.Event{{
		ID: "0190f5be-6c00-7000-8000-000000030001", SchemaVersion: v1.SchemaVersion,
		DeviceID: deviceID, Sequence: 1, CollectedAt: env.now.Add(-time.Minute),
		ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindContentMatch,
		Host:    v1.Host{Hostname: "demo-source", IP: "203.0.113.50"},
		Actor:   &v1.Actor{UID: 900001, EUID: 900001, Username: "demo_zhang"},
		Process: &v1.Process{PID: 4520, Executable: "/usr/local/bin/ai-assistant"},
		Flow: &v1.Flow{
			SourceIP: "203.0.113.50", DestinationIP: "203.0.113.88", DestinationPort: 443,
			Protocol: "tcp", Domain: "api.ai-assistant.example.invalid",
			DomainVisibility: v1.VisibilityObserved,
		},
		Content: &v1.ContentEvidence{
			Visibility: v1.VisibilityScanned, RuleIDs: []string{"credential.aws-access-key"},
			ContentType: "credential", MatchCount: 1, MaskedHash: "hmac-sha256:9f3a6c2e1b8047d1",
		},
	}}
	for index := 0; index < 505; index++ {
		events = append(events, v1.Event{
			ID:            fmt.Sprintf("0190f5be-6c00-7000-8000-%012d", index+10000),
			SchemaVersion: v1.SchemaVersion, DeviceID: deviceID, Sequence: uint64(index + 2),
			CollectedAt: env.now.Add(time.Duration(index) * time.Millisecond),
			ClockTrust:  v1.ClockTrustReliable, Kind: v1.EventKindNetworkConnect,
			Host: v1.Host{Hostname: "demo-source", IP: "203.0.113.50"},
			Flow: &v1.Flow{
				SourceIP: "203.0.113.50", DestinationIP: "172.16.10.253", DestinationPort: 3129,
				Protocol: "tcp", DomainVisibility: v1.VisibilityUnknown,
			},
		})
	}
	hash, err := v1.ChainHash("", events)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.AcceptBatch(t.Context(), deviceID, v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "0190f5be-6c00-7000-8000-000000030101",
		DeviceID: deviceID, BatchHash: hash, Signature: "test", Events: events,
	}, env.now); err != nil {
		t.Fatal(err)
	}
	cookie := env.login(t)
	resp := perform(t, env.admin, http.MethodGet, "/api/v1/alerts/stream?limit=200", nil,
		map[string]string{"Cookie": cookie})
	var body struct {
		Items []alertStreamItem `json:"items"`
		Count int               `json:"count"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Count != 1 || len(body.Items) != 1 || body.Items[0].Category != "content" ||
		body.Items[0].Severity != "critical" {
		t.Fatalf("content alert was starved by internal network noise: %#v", body)
	}
}

func TestAlertStreamRemoteCategoryKeepsConfirmedReturnEventsSeparate(t *testing.T) {
	env := newTestEnv(t)
	deviceID, _ := enrollGatewayForTest(t, env, store.DeviceRoleAgent, "source-135", "172.16.50.135")
	events := []v1.Event{{
		ID: "0190f5be-6c00-7000-8000-000000040001", SchemaVersion: v1.SchemaVersion,
		DeviceID: deviceID, Sequence: 1, CollectedAt: env.now,
		ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindRemoteEgress,
		Host:    v1.Host{Hostname: "source-135", IP: "172.16.50.135"},
		Actor:   &v1.Actor{UID: 1423602104, Username: "linyiyao"},
		Process: &v1.Process{PID: 128042, Executable: "/usr/sbin/xrdp-chansrv"},
		Flow: &v1.Flow{
			SourceIP: "172.16.50.135", DestinationIP: "172.16.10.253", DestinationPort: 3389, Protocol: "tcp",
		},
		Attributes: map[string]string{
			"file_transfer_confirmed": "true", "transfer_process": "xrdp-chansrv",
			"protocol": "rdp", "file_name": "source.zip", "remote_computer": "tri-mac-006",
		},
	}}
	for index := 0; index < 205; index++ {
		events = append(events, v1.Event{
			ID:            fmt.Sprintf("0190f5be-6c00-7000-8000-%012d", index+10000),
			SchemaVersion: v1.SchemaVersion, DeviceID: deviceID, Sequence: uint64(index + 2),
			CollectedAt: env.now.Add(time.Duration(index+1) * time.Second),
			ClockTrust:  v1.ClockTrustReliable, Kind: v1.EventKindClientDegraded,
			Host:       v1.Host{Hostname: "source-135", IP: "172.16.50.135"},
			Attributes: map[string]string{"reasons": fmt.Sprintf("test-%d", index)},
		})
	}
	hash, err := v1.ChainHash("", events)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.AcceptBatch(t.Context(), deviceID, v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "0190f5be-6c00-7000-8000-000000040101",
		DeviceID: deviceID, BatchHash: hash, Signature: "test", Events: events,
	}, env.now); err != nil {
		t.Fatal(err)
	}

	cookie := env.login(t)
	resp := perform(t, env.admin, http.MethodGet,
		"/api/v1/alerts/stream?limit=200&category=remote_session", nil,
		map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("remote alert stream status = %d", resp.StatusCode)
	}
	var body struct {
		Items []alertStreamItem `json:"items"`
		Count int               `json:"count"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Count != 1 || len(body.Items) != 1 {
		t.Fatalf("remote stream count = %d len = %d, want 1", body.Count, len(body.Items))
	}
	item := body.Items[0]
	if item.Kind != "remote_session_egress" || item.Category != "remote_session" ||
		item.Protocol != "rdp" || item.Evidence["protocol"] != "rdp" ||
		item.Evidence["file_name"] != "source.zip" || item.Actor != "linyiyao" {
		t.Fatalf("remote stream item = %#v", item)
	}
}

func TestAlertStreamSuppressesAllowedInboundUploads(t *testing.T) {
	env := newTestEnv(t)
	deviceID, _ := enrollGatewayForTest(t, env, store.DeviceRoleAgent, "source-131", "172.16.50.131")
	event := func(id, session, args string, sequence uint64, at time.Time) v1.Event {
		return v1.Event{
			ID: id, SchemaVersion: v1.SchemaVersion, DeviceID: deviceID,
			Sequence: sequence, CollectedAt: at, ClockTrust: v1.ClockTrustReliable,
			Kind:    v1.EventKindRemoteEgress,
			Host:    v1.Host{Hostname: "source-131", IP: "172.16.50.131"},
			Actor:   &v1.Actor{UID: 1000, Username: "chenang"},
			Process: &v1.Process{PID: 42, Executable: "/usr/sbin/sshd"},
			Attributes: map[string]string{
				"session_id": session, "protocol": "ssh", "remote_ip": "172.16.10.253",
				"bytes_out_delta": "1024", "file_transfer_confirmed": "true",
				"transfer_process": "rsync", "transfer_args": args,
			},
		}
	}
	events := []v1.Event{
		event("0190f5be-6c00-7000-8000-000000060001", "receiver", `["rsync","--server",".","/data/dest"]`, 1, env.now),
		event("0190f5be-6c00-7000-8000-000000060002", "sender", `["rsync","--server","--sender","/data/source","."]`, 2, env.now.Add(time.Second)),
	}
	hash, err := v1.ChainHash("", events)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.AcceptBatch(t.Context(), deviceID, v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "0190f5be-6c00-7000-8000-000000060101",
		DeviceID: deviceID, BatchHash: hash, Signature: "test", Events: events,
	}, env.now); err != nil {
		t.Fatal(err)
	}
	cookie := env.login(t)
	resp := perform(t, env.admin, http.MethodGet,
		"/api/v1/alerts/stream?limit=200&category=remote_session", nil,
		map[string]string{"Cookie": cookie})
	var body struct {
		Items []alertStreamItem `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if len(body.Items) != 1 || body.Items[0].Evidence["session_id"] != "sender" {
		t.Fatalf("inbound upload suppression = %#v", body.Items)
	}
}

func TestAlertStreamSSHReturnIncludesFileMetadataAndTransferBytes(t *testing.T) {
	env := newTestEnv(t)
	deviceID, _ := enrollGatewayForTest(t, env, store.DeviceRoleAgent, "source-131", "172.16.50.131")
	event := v1.Event{
		ID: "0190f5be-6c00-7000-8000-000000050001", SchemaVersion: v1.SchemaVersion,
		DeviceID: deviceID, Sequence: 1, CollectedAt: env.now,
		ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindRemoteEgress,
		Host:    v1.Host{Hostname: "source-131", IP: "172.16.50.131"},
		Actor:   &v1.Actor{UID: 1423602170, Username: "chenang", AccountSource: "ad"},
		Process: &v1.Process{PID: 543759, Executable: "/usr/sbin/sshd"},
		Flow: &v1.Flow{
			SourceIP: "172.16.50.131", SourcePort: 22,
			DestinationIP: "172.16.10.253", DestinationPort: 58854, Protocol: "tcp",
		},
		Attributes: map[string]string{
			"file_transfer_confirmed": "true", "transfer_process": "sftp-server",
			"protocol": "ssh", "session_id": "session-ssh",
			"bytes_out_delta": "8120", "bytes_out_total": "8120",
			"file_name": "report.txt", "file_size_bytes": "7873",
		},
	}
	hash, err := v1.ChainHash("", []v1.Event{event})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.AcceptBatch(t.Context(), deviceID, v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "0190f5be-6c00-7000-8000-000000050101",
		DeviceID: deviceID, BatchHash: hash, Signature: "test", Events: []v1.Event{event},
	}, env.now); err != nil {
		t.Fatal(err)
	}
	cookie := env.login(t)
	resp := perform(t, env.admin, http.MethodGet,
		"/api/v1/alerts/stream?limit=200&category=remote_session", nil,
		map[string]string{"Cookie": cookie})
	var body struct {
		Items []alertStreamItem `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if len(body.Items) != 1 {
		t.Fatalf("SSH return stream items = %#v", body.Items)
	}
	item := body.Items[0]
	if item.Protocol != "ssh" || item.Evidence["file_name"] != "report.txt" ||
		item.Evidence["file_size_bytes"] != "7873" || item.Evidence["bytes_out_delta"] != "8120" {
		t.Fatalf("SSH return item = %#v", item)
	}
	if !strings.Contains(item.Message, "report.txt") || !strings.Contains(item.Message, "7.7 KiB") {
		t.Fatalf("SSH return message = %q", item.Message)
	}
}

func TestGatewayObservationDistanceUsesRequestInterval(t *testing.T) {
	end := time.Date(2026, 12, 18, 1, 29, 28, 0, time.UTC)
	duration := uint64(90_000)
	summary := store.GatewaySummaryRecord{GatewaySummary: v1.GatewaySummary{
		CollectedAt: end, DurationMillis: &duration,
	}}
	if delta, ok := gatewayObservationDistance(summary, end.Add(-90*time.Second)); !ok || delta != 0 {
		t.Fatalf("start-of-interval correlation = %s %v", delta, ok)
	}
	if delta, ok := gatewayObservationDistance(summary, end.Add(-30*time.Second)); !ok || delta != 0 {
		t.Fatalf("inside-interval correlation = %s %v", delta, ok)
	}
	if _, ok := gatewayObservationDistance(summary, end.Add(-2*time.Minute)); ok {
		t.Fatal("connection before the gateway request interval correlated")
	}
}
