package behavior

import (
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

const defaultProxyDomainWait = 5 * time.Second

func proxyHintKey(socket socketInfo) flowHintKey {
	return flowHintKey{
		sourceIP: socket.local.String(), sourcePort: socket.lport,
		targetIP: socket.remote.String(), targetPort: socket.rport,
		protocol: socket.protocol,
	}
}

// processNetworkRecord requires TCP sockets to reach ESTABLISHED before they
// become security events. Failed or refused connection attempts are not
// alerts. ESTABLISHED connections wait briefly for CONNECT/SNI/DNS evidence.
func (c *LinuxCollector) processNetworkRecord(record Record, socket socketInfo, now time.Time, output *[]Record) {
	if record.Flow != nil && record.Flow.Protocol == "tcp" && socket.state != "01" {
		if !c.deferTCPConfirmation(record, socket, now) {
			return
		}
		socket.state = "01"
		if record.Attributes == nil {
			record.Attributes = make(map[string]string)
		}
		record.Attributes["socket_state"] = "01"
	}
	c.processEstablishedNetworkRecord(record, socket, now, output)
}

func (c *LinuxCollector) processEstablishedNetworkRecord(record Record, socket socketInfo, now time.Time, output *[]Record) {
	domainWait := record.Flow != nil && record.Flow.Domain == "" && c.hintsOn.Load() &&
		(record.Flow.ViaProxy || record.Flow.Protocol == "tcp" &&
			(record.Flow.DestinationPort == 80 || record.Flow.DestinationPort == 443))
	if !domainWait {
		*output = append(*output, record)
		return
	}
	key := proxyHintKey(socket)
	c.pendingProxyMu.Lock()
	if c.pendingProxy == nil {
		c.pendingProxy = make(map[flowHintKey]pendingProxyRecord)
	}
	c.pendingProxy[key] = pendingProxyRecord{
		Record: record, Socket: socket, Deadline: now.Add(defaultProxyDomainWait),
	}
	c.pendingProxyMu.Unlock()

	// Close the race where the CONNECT packet was parsed between the initial
	// lookup and insertion into the pending map.
	if hint, ok := c.hints.lookup(socket, now); ok {
		c.observeProxyDomainHint(key, hint)
	}
}

func (c *LinuxCollector) observeProxyDomainHint(key flowHintKey, hint domainHint) {
	c.pendingProxyMu.Lock()
	pending, ok := c.pendingProxy[key]
	if ok {
		delete(c.pendingProxy, key)
	}
	c.pendingProxyMu.Unlock()
	if !ok || pending.Record.Flow == nil {
		return
	}
	record := pending.Record
	flow := *record.Flow
	flow.Domain = hint.Domain
	flow.DomainSource = hint.Source
	flow.DomainVisibility = v1.VisibilityKnown
	record.Flow = &flow
	if record.Attributes == nil {
		record.Attributes = make(map[string]string)
	} else {
		attributes := make(map[string]string, len(record.Attributes)+1)
		for key, value := range record.Attributes {
			attributes[key] = value
		}
		record.Attributes = attributes
	}
	record.Attributes["domain_enrichment"] = hint.Source
	if record.Process != nil {
		c.recentMu.Lock()
		recent, exists := c.recentFlows[record.Process.PID]
		if exists && recent.flow.SourcePort == flow.SourcePort &&
			recent.flow.DestinationIP == flow.DestinationIP &&
			recent.flow.DestinationPort == flow.DestinationPort {
			recent.flow = flow
			c.recentFlows[record.Process.PID] = recent
		}
		c.recentMu.Unlock()
	}
	c.enqueueRelevant([]Record{record})
}

func (c *LinuxCollector) flushExpiredProxyDomains(now time.Time) []Record {
	c.pendingProxyMu.Lock()
	defer c.pendingProxyMu.Unlock()
	var records []Record
	for key, pending := range c.pendingProxy {
		if now.Before(pending.Deadline) {
			continue
		}
		delete(c.pendingProxy, key)
		record := pending.Record
		if record.Attributes == nil {
			record.Attributes = make(map[string]string)
		} else {
			attributes := make(map[string]string, len(record.Attributes)+2)
			for name, value := range record.Attributes {
				attributes[name] = value
			}
			record.Attributes = attributes
		}
		record.Attributes["domain_enrichment"] = "proxy_connect_unresolved"
		record.Attributes["domain_wait_ms"] = "5000"
		records = append(records, record)
	}
	return records
}
