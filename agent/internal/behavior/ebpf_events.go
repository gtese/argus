package behavior

import (
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

const (
	ebpfEventExec    uint32 = 1
	ebpfEventExit    uint32 = 2
	ebpfEventConnect uint32 = 3
)

type ebpfObservation struct {
	Kind       uint32
	PID        uint32
	TGID       uint32
	Lost       uint64
	ObservedAt time.Time
}

func (c *LinuxCollector) handleEBPF(observation ebpfObservation) {
	if observation.Lost > 0 {
		c.dropped.Add(observation.Lost)
		c.addStartupReason("ebpf_perf_lost_samples")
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
	c.refreshUsers(now)
	pid := int(observation.PID)
	info, err := readProcess(c.opts.ProcRoot, pid, c.users, c.opts.MaxArgs, c.opts.MaxArgBytes)

	switch observation.Kind {
	case ebpfEventExec:
		if err == nil {
			c.processes[info.key] = info
			c.enqueue([]Record{{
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
			c.enqueue([]Record{{
				ObservedAt: now,
				Kind:       v1.EventKindProcessExit,
				Actor:      cloneActor(old.actor),
				Process:    cloneProcess(old.process),
			}})
		}
	case ebpfEventConnect:
		if err != nil {
			c.addStartupReason("ebpf_connect_unresolved")
			return
		}
		c.enqueue(c.networkRecordsForProcess(info, now))
	}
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
		records = append(records, c.networkRecord(item, now, "ebpf_connect"))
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
	return Record{
		ObservedAt: now,
		Kind:       v1.EventKindNetworkConnect,
		Actor:      cloneActor(item.proc.actor),
		Process:    cloneProcess(item.proc.process),
		Flow: &v1.Flow{
			SourceIP:         item.socket.local.String(),
			SourcePort:       item.socket.lport,
			DestinationIP:    item.socket.remote.String(),
			DestinationPort:  item.socket.rport,
			Protocol:         item.socket.protocol,
			Domain:           domain,
			DomainSource:     domainSource,
			DomainVisibility: visibility,
			ViaProxy:         viaProxy,
		},
		Attributes: map[string]string{
			"socket_state": item.socket.state,
			"source":       source,
		},
	}
}
