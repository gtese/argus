package behavior

import (
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

const (
	ebpfEventExec     uint32 = 1
	ebpfEventExit     uint32 = 2
	ebpfEventConnect  uint32 = 3
	ebpfEventTCPState uint32 = 4
	ebpfEventOpen     uint32 = 5
)

type ebpfObservation struct {
	Kind            uint32
	PID             uint32
	TGID            uint32
	OldState        int
	NewState        int
	SourceIP        string
	DestinationIP   string
	SourcePort      uint16
	DestinationPort uint16
	OpenFlags       uint32
	FilePath        string
	Lost            uint64
	ObservedAt      time.Time
}

func (c *LinuxCollector) handleEBPF(observation ebpfObservation) {
	if observation.Lost > 0 {
		c.dropped.Add(observation.Lost)
		c.addStartupReason("ebpf_perf_lost_samples")
	}
	if observation.Kind == ebpfEventTCPState {
		now := observation.ObservedAt.UTC()
		if now.IsZero() {
			now = c.opts.Now().UTC()
		}
		c.pollMu.Lock()
		c.handleTCPStateObservation(observation, now)
		c.pollMu.Unlock()
		return
	}
	if observation.Kind == ebpfEventOpen {
		c.observeTransferOpen(observation)
		return
	}
	if observation.PID == 0 {
		return
	}
	now := observation.ObservedAt.UTC()
	if now.IsZero() {
		now = c.opts.Now().UTC()
	}
	c.pollMu.Lock()
	defer c.pollMu.Unlock()
	pid := int(observation.PID)
	info, err := c.readProcess(pid)

	switch observation.Kind {
	case ebpfEventExec:
		if err == nil {
			c.processes[info.key] = info
			c.noteSessionFileTransfer(info, now)
			c.enqueueRelevant([]Record{{
				ObservedAt: now,
				Kind:       v1.EventKindProcessExec,
				Actor:      cloneActor(info.actor),
				Process:    cloneProcess(info.process),
			}})
		}
	case ebpfEventExit:
		var old procInfo
		found := err == nil
		if found {
			old = info
		} else {
			for key, candidate := range c.processes {
				if key.pid == pid {
					old, found = candidate, true
					delete(c.processes, key)
					break
				}
			}
		}
		if found {
			if isFileTransferProcess(old.process.Executable) {
				c.sessionMu.Lock()
				delete(c.transferProcessParents, pid)
				c.sessionMu.Unlock()
			}
			c.enqueueRelevant([]Record{{
				ObservedAt: now,
				Kind:       v1.EventKindProcessExit,
				Actor:      cloneActor(old.actor),
				Process:    cloneProcess(old.process),
			}})
		}
	case ebpfEventConnect:
		if err != nil {
			c.connectUnresolved.Add(1)
			return
		}
		c.enqueueRelevant(c.networkRecordsForProcess(info, now))
	}
}

func (c *LinuxCollector) enqueueRelevant(records []Record) {
	if c.opts.SessionFocused {
		records = filterSessionFocused(records)
	}
	c.enqueue(records)
}

func (c *LinuxCollector) networkRecordsForProcess(info procInfo, now time.Time) []Record {
	owners, _ := readSocketOwners(c.opts.ProcRoot, map[procKey]procInfo{info.key: info}, c.opts.MaxFDScans)
	sockets, _, _, _ := readSockets(c.opts.ProcRoot, owners, c.opts.MaxSockets)
	records := make([]Record, 0, len(sockets))
	for _, item := range sockets {
		if item.proc.key != info.key {
			continue
		}
		key := flowKey{
			pid: item.proc.key.pid, start: item.proc.key.start, protocol: item.socket.protocol,
			local:  item.socket.local.String() + ":" + itoa16(item.socket.lport),
			remote: item.socket.remote.String() + ":" + itoa16(item.socket.rport),
			inode:  item.socket.inode,
		}
		if _, exists := c.flows[key]; exists {
			continue
		}
		c.flows[key] = flowState{firstSeen: now, proc: item.proc, socket: item.socket}
		record := c.networkRecord(item, now, "ebpf_connect")
		c.processNetworkRecord(record, item.socket, now, &records)
	}
	return records
}

func itoa16(value uint16) string {
	if value == 0 {
		return "0"
	}
	const digits = "0123456789"
	var buf [5]byte
	i := len(buf)
	for value > 0 {
		i--
		buf[i] = digits[value%10]
		value /= 10
	}
	return string(buf[i:])
}

type recentFlow struct {
	flow  v1.Flow
	at    time.Time
	actor *v1.Actor
	proc  *v1.Process
}

// RecentFlow returns the most recent observed network destination for a PID.
// It lets the content sensor attach a valid destination to short-lived
// processes whose /proc socket already disappeared by the time a perf chunk
// is scanned.
func (c *LinuxCollector) RecentFlow(pid int) *v1.Flow {
	c.recentMu.Lock()
	defer c.recentMu.Unlock()
	item, ok := c.recentFlows[pid]
	if !ok || c.opts.Now().UTC().Sub(item.at) > 15*time.Minute {
		return nil
	}
	flow := item.flow
	return &flow
}

// CurrentFlow resolves the live remote socket for a short-lived process at the
// moment a plaintext transport write is observed. This avoids waiting for the
// next poll after the connection has already closed.
func (c *LinuxCollector) CurrentFlow(pid int) *v1.Flow {
	c.pollMu.Lock()
	defer c.pollMu.Unlock()
	now := c.opts.Now().UTC()
	info, err := c.readProcess(pid)
	if err != nil {
		return nil
	}
	owners, _ := readSocketOwners(c.opts.ProcRoot, map[procKey]procInfo{info.key: info}, c.opts.MaxFDScans)
	sockets, _, _, err := readSockets(c.opts.ProcRoot, owners, c.opts.MaxSockets)
	if err != nil {
		return nil
	}
	for _, item := range sockets {
		if item.proc.key != info.key {
			continue
		}
		record := c.networkRecord(item, now, "ssl_write_live_socket")
		if record.Flow == nil {
			continue
		}
		flow := *record.Flow
		return &flow
	}
	return nil
}

func (c *LinuxCollector) networkRecord(item socketItem, now time.Time, source string) Record {
	domain, domainSource := domainFromArgs(item.proc.process.Args, item.proc.process.Executable)
	if hinted, ok := c.hints.lookup(item.socket, now); ok {
		domain, domainSource = hinted.Domain, hinted.Source
	}
	visibility := v1.VisibilityUnknown
	if domain != "" {
		visibility = v1.VisibilityKnown
	}
	viaProxy := c.opts.ProxyIP != "" && item.socket.remote.String() == c.opts.ProxyIP
	flow := v1.Flow{
		SourceIP:         item.socket.local.String(),
		SourcePort:       item.socket.lport,
		DestinationIP:    item.socket.remote.String(),
		DestinationPort:  item.socket.rport,
		Protocol:         item.socket.protocol,
		Domain:           domain,
		DomainSource:     domainSource,
		DomainVisibility: visibility,
		ViaProxy:         viaProxy,
	}
	c.recentMu.Lock()
	c.recentFlows[item.proc.key.pid] = recentFlow{
		flow: flow, at: now, actor: cloneActor(item.proc.actor),
		proc: cloneProcess(item.proc.process),
	}
	for len(c.recentFlows) > 1024 {
		var oldestPID int
		var oldest time.Time
		for pid, candidate := range c.recentFlows {
			if oldest.IsZero() || candidate.at.Before(oldest) {
				oldest, oldestPID = candidate.at, pid
			}
		}
		delete(c.recentFlows, oldestPID)
	}
	c.recentMu.Unlock()
	return Record{
		ObservedAt: now,
		Kind:       v1.EventKindNetworkConnect,
		Actor:      cloneActor(item.proc.actor),
		Process:    cloneProcess(item.proc.process),
		Flow:       &flow,
		Attributes: map[string]string{
			"socket_state": item.socket.state,
			"source":       source,
		},
	}
}
