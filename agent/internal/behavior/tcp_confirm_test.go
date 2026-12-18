package behavior

import (
	"net/netip"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func tcpAttemptFixture() (socketInfo, Record) {
	socket := socketInfo{
		local: netip.MustParseAddr("172.16.50.134"), lport: 40470,
		remote: netip.MustParseAddr("157.240.12.36"), rport: 443,
		protocol: "tcp", state: "02",
	}
	flow := v1.Flow{
		SourceIP: "172.16.50.134", SourcePort: 40470,
		DestinationIP: "157.240.12.36", DestinationPort: 443,
		Protocol: "tcp", DomainVisibility: v1.VisibilityUnknown,
	}
	record := Record{
		ObservedAt: time.Date(2026, 12, 18, 2, 29, 57, 0, time.UTC),
		Kind:       v1.EventKindNetworkConnect,
		Actor:      &v1.Actor{UID: 1423602104, Username: "linyiyao"},
		Process:    &v1.Process{PID: 122929, Executable: "/opt/codex"},
		Flow:       &flow, Attributes: map[string]string{"source": "ebpf_connect"},
	}
	return socket, record
}

func TestFailedTCPConnectionAttemptDoesNotBecomeSecurityEvent(t *testing.T) {
	collector := NewLinuxCollector(LinuxOptions{})
	socket, record := tcpAttemptFixture()
	var immediate []Record
	collector.processNetworkRecord(record, socket, record.ObservedAt, &immediate)
	if len(immediate) != 0 {
		t.Fatalf("SYN_SENT emitted immediately: %#v", immediate)
	}
	collector.handleTCPStateObservation(ebpfObservation{
		Kind: ebpfEventTCPState, OldState: 2, NewState: 7,
		SourceIP: socket.local.String(), SourcePort: socket.lport,
		DestinationIP: socket.remote.String(), DestinationPort: socket.rport,
	}, record.ObservedAt.Add(time.Second))
	collector.mu.Lock()
	defer collector.mu.Unlock()
	if len(collector.queue) != 0 {
		t.Fatalf("failed TCP attempt entered event queue: %#v", collector.queue)
	}
	collector.pendingTCPMu.Lock()
	defer collector.pendingTCPMu.Unlock()
	if len(collector.pendingTCP) != 0 {
		t.Fatalf("failed TCP tuple remained pending: %#v", collector.pendingTCP)
	}
}

func TestEstablishedTCPConnectionBecomesSecurityEvent(t *testing.T) {
	collector := NewLinuxCollector(LinuxOptions{})
	socket, record := tcpAttemptFixture()
	var immediate []Record
	collector.processNetworkRecord(record, socket, record.ObservedAt, &immediate)
	collector.handleTCPStateObservation(ebpfObservation{
		Kind: ebpfEventTCPState, OldState: 2, NewState: 1,
		SourceIP: socket.local.String(), SourcePort: socket.lport,
		DestinationIP: socket.remote.String(), DestinationPort: socket.rport,
	}, record.ObservedAt.Add(50*time.Millisecond))
	collector.mu.Lock()
	defer collector.mu.Unlock()
	if len(collector.queue) != 1 || collector.queue[0].Attributes["socket_state"] != "01" ||
		collector.queue[0].Attributes["connection_confirmed"] != "tcp_established" {
		t.Fatalf("established TCP events = %#v", collector.queue)
	}
}

func TestEstablishedStateArrivingBeforeConnectObservationClosesRace(t *testing.T) {
	collector := NewLinuxCollector(LinuxOptions{})
	socket, record := tcpAttemptFixture()
	collector.handleTCPStateObservation(ebpfObservation{
		Kind: ebpfEventTCPState, OldState: 2, NewState: 1,
		SourceIP: socket.local.String(), SourcePort: socket.lport,
		DestinationIP: socket.remote.String(), DestinationPort: socket.rport,
	}, record.ObservedAt.Add(10*time.Millisecond))
	var immediate []Record
	collector.processNetworkRecord(record, socket, record.ObservedAt.Add(20*time.Millisecond), &immediate)
	if len(immediate) != 1 || immediate[0].Attributes["socket_state"] != "01" {
		t.Fatalf("confirmed-before-connect event = %#v", immediate)
	}
}

func TestDirectTLSConnectionWaitsForSNIDomain(t *testing.T) {
	collector := NewLinuxCollector(LinuxOptions{})
	collector.hintsOn.Store(true)
	socket, record := tcpAttemptFixture()
	socket.state = "01"
	var immediate []Record
	collector.processNetworkRecord(record, socket, record.ObservedAt, &immediate)
	if len(immediate) != 0 {
		t.Fatalf("direct TLS event emitted without waiting for SNI: %#v", immediate)
	}
	collector.observeProxyDomainHint(proxyHintKey(socket), domainHint{
		Domain: "chatgpt.com", Source: "tls_sni", Expires: record.ObservedAt.Add(time.Minute),
	})
	collector.mu.Lock()
	defer collector.mu.Unlock()
	if len(collector.queue) != 1 || collector.queue[0].Flow.Domain != "chatgpt.com" ||
		collector.queue[0].Flow.DomainSource != "tls_sni" ||
		collector.queue[0].Attributes["domain_enrichment"] != "tls_sni" {
		t.Fatalf("direct TLS domain event = %#v", collector.queue)
	}
}
