package behavior

import "time"

const (
	defaultTCPConfirmTTL = 2 * time.Minute
	maxPendingTCP        = 2048
	maxConfirmedTCP      = 1024
)

type tcpConfirmKey struct {
	sourceIP        string
	sourcePort      uint16
	destinationIP   string
	destinationPort uint16
}

type pendingTCPRecord struct {
	Record   Record
	Socket   socketInfo
	Deadline time.Time
}

func tcpKeyForSocket(socket socketInfo) tcpConfirmKey {
	return tcpConfirmKey{
		sourceIP: socket.local.String(), sourcePort: socket.lport,
		destinationIP: socket.remote.String(), destinationPort: socket.rport,
	}
}

func tcpKeyForObservation(observation ebpfObservation) tcpConfirmKey {
	return tcpConfirmKey{
		sourceIP: observation.SourceIP, sourcePort: observation.SourcePort,
		destinationIP: observation.DestinationIP, destinationPort: observation.DestinationPort,
	}
}

// deferTCPConfirmation records a SYN_SENT connection attempt. It returns true
// when the state tracepoint already proved that this tuple reached ESTABLISHED.
func (c *LinuxCollector) deferTCPConfirmation(record Record, socket socketInfo, now time.Time) bool {
	key := tcpKeyForSocket(socket)
	c.pendingTCPMu.Lock()
	defer c.pendingTCPMu.Unlock()
	if c.pendingTCP == nil {
		c.pendingTCP = make(map[tcpConfirmKey]pendingTCPRecord)
	}
	c.pendingTCP[key] = pendingTCPRecord{
		Record: record, Socket: socket, Deadline: now.Add(defaultTCPConfirmTTL),
	}
	if confirmedAt, ok := c.confirmedTCP[key]; ok && now.Sub(confirmedAt) <= 10*time.Second {
		delete(c.confirmedTCP, key)
		return true
	}
	for len(c.pendingTCP) > maxPendingTCP {
		var oldestKey tcpConfirmKey
		var oldest time.Time
		for candidate, pending := range c.pendingTCP {
			if oldest.IsZero() || pending.Deadline.Before(oldest) {
				oldest, oldestKey = pending.Deadline, candidate
			}
		}
		delete(c.pendingTCP, oldestKey)
	}
	return false
}

func (c *LinuxCollector) handleTCPStateObservation(observation ebpfObservation, now time.Time) {
	key := tcpKeyForObservation(observation)
	if observation.NewState == 7 { // TCP_CLOSE: connection attempt failed or ended.
		c.pendingTCPMu.Lock()
		delete(c.pendingTCP, key)
		c.pendingTCPMu.Unlock()
		return
	}
	if observation.NewState != 1 || observation.SourceIP == "" || observation.DestinationIP == "" {
		return
	}
	c.pendingTCPMu.Lock()
	pending, ok := c.pendingTCP[key]
	if ok {
		delete(c.pendingTCP, key)
	} else {
		if c.confirmedTCP == nil {
			c.confirmedTCP = make(map[tcpConfirmKey]time.Time)
		}
		c.confirmedTCP[key] = now
		for len(c.confirmedTCP) > maxConfirmedTCP {
			var oldestKey tcpConfirmKey
			var oldest time.Time
			for candidate, confirmedAt := range c.confirmedTCP {
				if oldest.IsZero() || confirmedAt.Before(oldest) {
					oldest, oldestKey = confirmedAt, candidate
				}
			}
			delete(c.confirmedTCP, oldestKey)
		}
	}
	c.pendingTCPMu.Unlock()
	if !ok {
		return
	}
	c.emitTCPConfirmed(pending, now)
}

func (c *LinuxCollector) confirmPendingSocket(socket socketInfo, now time.Time) {
	key := tcpKeyForSocket(socket)
	c.pendingTCPMu.Lock()
	pending, ok := c.pendingTCP[key]
	if ok {
		delete(c.pendingTCP, key)
	}
	c.pendingTCPMu.Unlock()
	if ok {
		c.emitTCPConfirmed(pending, now)
	}
}

func (c *LinuxCollector) emitTCPConfirmed(pending pendingTCPRecord, now time.Time) {
	socket := pending.Socket
	socket.state = "01"
	record := pending.Record
	if record.Attributes == nil {
		record.Attributes = make(map[string]string)
	} else {
		attributes := make(map[string]string, len(record.Attributes)+1)
		for name, value := range record.Attributes {
			attributes[name] = value
		}
		record.Attributes = attributes
	}
	record.Attributes["socket_state"] = "01"
	record.Attributes["connection_confirmed"] = "tcp_established"
	var records []Record
	c.processEstablishedNetworkRecord(record, socket, now, &records)
	c.enqueueRelevant(records)
}

func (c *LinuxCollector) pruneTCPConfirmations(now time.Time) {
	c.pendingTCPMu.Lock()
	defer c.pendingTCPMu.Unlock()
	for key, pending := range c.pendingTCP {
		if !now.Before(pending.Deadline) {
			delete(c.pendingTCP, key)
		}
	}
	for key, confirmedAt := range c.confirmedTCP {
		if now.Sub(confirmedAt) > 10*time.Second {
			delete(c.confirmedTCP, key)
		}
	}
}
