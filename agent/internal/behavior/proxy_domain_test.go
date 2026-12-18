package behavior

import (
	"net/netip"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func proxyPendingFixture() (socketInfo, v1.Flow, Record) {
	socket := socketInfo{
		local: netip.MustParseAddr("172.16.50.135"), lport: 44444,
		remote: netip.MustParseAddr("172.16.10.253"), rport: 3129, protocol: "tcp", state: "01",
	}
	flow := v1.Flow{
		SourceIP: "172.16.50.135", SourcePort: 44444,
		DestinationIP: "172.16.10.253", DestinationPort: 3129,
		Protocol: "tcp", DomainVisibility: v1.VisibilityUnknown, ViaProxy: true,
	}
	record := Record{
		ObservedAt: time.Date(2026, 12, 18, 1, 0, 0, 0, time.UTC),
		Kind:       v1.EventKindNetworkConnect,
		Actor:      &v1.Actor{UID: 1423602104, Username: "linyiyao"},
		Process:    &v1.Process{PID: 2358969, Executable: "/home/linyiyao/agy"},
		Flow:       &flow, Attributes: map[string]string{"source": "ebpf_connect"},
	}
	return socket, flow, record
}

func TestProxyConnectionWaitsForConnectDomainAndKeepsProcessIdentity(t *testing.T) {
	collector := NewLinuxCollector(LinuxOptions{ProxyIP: "172.16.10.253"})
	collector.hintsOn.Store(true)
	socket, _, record := proxyPendingFixture()
	var immediate []Record
	collector.processNetworkRecord(record, socket, record.ObservedAt, &immediate)
	if len(immediate) != 0 {
		t.Fatalf("proxy connection emitted before CONNECT target: %#v", immediate)
	}
	collector.observeProxyDomainHint(proxyHintKey(socket), domainHint{
		Domain: "daily-cloudcode-pa.googleapis.com", Source: "proxy_connect",
		Expires: record.ObservedAt.Add(time.Minute),
	})
	collector.mu.Lock()
	defer collector.mu.Unlock()
	if len(collector.queue) != 1 || collector.queue[0].Flow == nil ||
		collector.queue[0].Flow.Domain != "daily-cloudcode-pa.googleapis.com" ||
		collector.queue[0].Flow.DomainSource != "proxy_connect" ||
		collector.queue[0].Process == nil || collector.queue[0].Process.PID != 2358969 ||
		collector.queue[0].Attributes["domain_enrichment"] != "proxy_connect" {
		t.Fatalf("enriched proxy record = %#v", collector.queue)
	}
}

func TestProxyConnectionTimeoutRemainsExplicitlyUnresolved(t *testing.T) {
	collector := NewLinuxCollector(LinuxOptions{ProxyIP: "172.16.10.253"})
	collector.hintsOn.Store(true)
	socket, _, record := proxyPendingFixture()
	var immediate []Record
	collector.processNetworkRecord(record, socket, record.ObservedAt, &immediate)
	expired := collector.flushExpiredProxyDomains(record.ObservedAt.Add(defaultProxyDomainWait + time.Second))
	if len(expired) != 1 || expired[0].Flow.Domain != "" ||
		expired[0].Attributes["domain_enrichment"] != "proxy_connect_unresolved" {
		t.Fatalf("expired proxy record = %#v", expired)
	}
}
