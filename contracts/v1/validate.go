package v1

import (
	"fmt"
	"net/netip"
	"strings"
)

var validKinds = map[EventKind]struct{}{
	EventKindSessionStart: {}, EventKindSessionEnd: {}, EventKindAuthFailure: {},
	EventKindSudoExec: {}, EventKindProcessExec: {}, EventKindProcessExit: {},
	EventKindNetworkConnect: {}, EventKindContentMatch: {}, EventKindInventorySudo: {},
	EventKindBrowserNavigate: {},
	EventKindRemoteEgress:    {},
	EventKindInventoryFW:     {}, EventKindInventoryPatch: {}, EventKindClientHeartbeat: {},
	EventKindClientDegraded: {},
}

func (e Event) Validate() error {
	if strings.TrimSpace(e.ID) == "" {
		return fmt.Errorf("event_id is required")
	}
	if e.SchemaVersion != SchemaVersion {
		return fmt.Errorf("schema_version must be %q", SchemaVersion)
	}
	if strings.TrimSpace(e.DeviceID) == "" {
		return fmt.Errorf("device_id is required")
	}
	if e.Sequence == 0 {
		return fmt.Errorf("sequence must be positive")
	}
	if e.CollectedAt.IsZero() {
		return fmt.Errorf("collected_at is required")
	}
	if _, ok := validKinds[e.Kind]; !ok {
		return fmt.Errorf("unsupported kind %q", e.Kind)
	}
	if e.ClockTrust != ClockTrustReliable && e.ClockTrust != ClockTrustUnreliable {
		return fmt.Errorf("invalid clock_trust %q", e.ClockTrust)
	}
	if strings.TrimSpace(e.Host.Hostname) == "" {
		return fmt.Errorf("host.hostname is required")
	}
	if _, err := netip.ParseAddr(e.Host.IP); err != nil {
		return fmt.Errorf("host.ip: %w", err)
	}
	switch e.Kind {
	case EventKindProcessExec, EventKindProcessExit, EventKindSudoExec:
		if e.Process == nil {
			return fmt.Errorf("process is required for %s", e.Kind)
		}
	case EventKindNetworkConnect:
		if e.Flow == nil {
			return fmt.Errorf("flow is required for network.connect")
		}
		if _, err := netip.ParseAddr(e.Flow.DestinationIP); err != nil {
			return fmt.Errorf("flow.destination_ip: %w", err)
		}
	case EventKindContentMatch:
		if e.Content == nil {
			return fmt.Errorf("content is required for content.match")
		}
	}
	return nil
}

func (b Batch) Validate() error {
	if b.SchemaVersion != SchemaVersion {
		return fmt.Errorf("schema_version must be %q", SchemaVersion)
	}
	if strings.TrimSpace(b.BatchID) == "" {
		return fmt.Errorf("batch_id is required")
	}
	if len(b.Events) == 0 {
		return fmt.Errorf("events must not be empty")
	}
	seen := make(map[string]struct{}, len(b.Events))
	for i, event := range b.Events {
		if _, exists := seen[event.ID]; exists {
			return fmt.Errorf("duplicate event_id %q", event.ID)
		}
		seen[event.ID] = struct{}{}
		if err := event.Validate(); err != nil {
			return fmt.Errorf("events[%d]: %w", i, err)
		}
	}
	if strings.TrimSpace(b.DeviceID) == "" {
		return fmt.Errorf("device_id is required")
	}
	for i, event := range b.Events {
		if event.DeviceID != b.DeviceID {
			return fmt.Errorf("events[%d]: device_id does not match batch", i)
		}
	}
	return nil
}
