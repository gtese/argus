package store

import (
	"context"
	"net/netip"
	"sort"
	"strings"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func normalizeGatewayBatch(batch v1.GatewayBatch, gatewayID string) (v1.GatewayBatch, error) {
	if err := batch.Validate(); err != nil {
		return v1.GatewayBatch{}, err
	}
	if batch.GatewayID != gatewayID {
		return v1.GatewayBatch{}, ErrInvalidRole
	}
	normalized := batch
	normalized.Summaries = make([]v1.GatewaySummary, len(batch.Summaries))
	for i, summary := range batch.Summaries {
		value, err := v1.NormalizeGatewaySummary(summary)
		if err != nil {
			return v1.GatewayBatch{}, err
		}
		normalized.Summaries[i] = value
	}
	hash, err := v1.GatewayChainHash(normalized.PrevChainHash, normalized.Summaries)
	if err != nil || hash != normalized.BatchHash {
		return v1.GatewayBatch{}, ErrChainMismatch
	}
	return normalized, nil
}

func resolveGatewaySource(devices map[string]Device, sourceIP string) (string, string, string) {
	source, err := netip.ParseAddr(sourceIP)
	if err != nil {
		return "", "", GatewayCorrelationUnmatched
	}
	matches := make([]Device, 0, 2)
	for _, device := range devices {
		role, _ := NormalizeDeviceRole(device.Role)
		if role != DeviceRoleAgent {
			continue
		}
		addr, err := netip.ParseAddr(device.IP)
		if err == nil && addr == source {
			matches = append(matches, device)
		}
	}
	switch len(matches) {
	case 0:
		return "", "", GatewayCorrelationUnmatched
	case 1:
		return matches[0].ID, matches[0].Hostname, GatewayCorrelationMatched
	default:
		return "", "", GatewayCorrelationAmbiguous
	}
}

func (m *MemoryStore) AcceptGatewayBatch(_ context.Context, gatewayID string, batch v1.GatewayBatch, receivedAt time.Time) (AcceptResult, error) {
	normalized, err := normalizeGatewayBatch(batch, gatewayID)
	if err != nil {
		return AcceptResult{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	gateway, ok := m.devices[gatewayID]
	if !ok {
		return AcceptResult{}, ErrNotFound
	}
	if gateway.Role != DeviceRoleGateway {
		return AcceptResult{}, ErrInvalidRole
	}
	if existing, ok := m.gatewayBatches[batch.BatchID]; ok {
		if existing.gatewayID != gatewayID || existing.hash != batch.BatchHash {
			return AcceptResult{}, ErrBatchConflict
		}
		gateway.LastSeenAt = &receivedAt
		m.devices[gatewayID] = gateway
		return AcceptResult{Replayed: true}, nil
	}
	if normalized.PrevChainHash != m.gatewayChains[gatewayID] {
		return AcceptResult{}, ErrChainMismatch
	}
	for _, summary := range normalized.Summaries {
		if _, exists := m.gatewaySummaryIDs[summary.ID]; exists {
			return AcceptResult{}, ErrBatchConflict
		}
	}
	for _, summary := range normalized.Summaries {
		sourceDeviceID, sourceHostname, correlation := resolveGatewaySource(m.devices, summary.SourceIP)
		m.gatewaySummaries = append(m.gatewaySummaries, GatewaySummaryRecord{
			GatewaySummary:    summary,
			GatewayID:         gatewayID,
			GatewayHostname:   gateway.Hostname,
			ReceivedAt:        receivedAt,
			SourceDeviceID:    sourceDeviceID,
			SourceHostname:    sourceHostname,
			CorrelationState:  correlation,
			ContentVisibility: GatewayContentVisibilityUnknown,
		})
		m.gatewaySummaryIDs[summary.ID] = struct{}{}
	}
	m.gatewayBatches[batch.BatchID] = memoryGatewayBatch{gatewayID: gatewayID, hash: batch.BatchHash}
	m.gatewayChains[gatewayID] = batch.BatchHash
	gateway.LastSeenAt = &receivedAt
	m.devices[gatewayID] = gateway
	return AcceptResult{Inserted: len(normalized.Summaries)}, nil
}

func (m *MemoryStore) TouchGateway(_ context.Context, gatewayID string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	gateway, ok := m.devices[gatewayID]
	if !ok {
		return ErrNotFound
	}
	if gateway.Role != DeviceRoleGateway {
		return ErrInvalidRole
	}
	gateway.LastSeenAt = &at
	m.devices[gatewayID] = gateway
	return nil
}

func (m *MemoryStore) ListGatewaySummaries(_ context.Context, query GatewaySummaryQuery) ([]GatewaySummaryRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	limit := query.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	out := make([]GatewaySummaryRecord, 0, min(limit, len(m.gatewaySummaries)))
	for i := len(m.gatewaySummaries) - 1; i >= 0 && len(out) < limit; i-- {
		item := m.gatewaySummaries[i]
		if query.SourceDeviceID != "" && item.SourceDeviceID != query.SourceDeviceID {
			continue
		}
		if query.CorrelationState != "" && item.CorrelationState != query.CorrelationState {
			continue
		}
		if query.Action != "" && item.Action != query.Action {
			continue
		}
		if query.Domain != "" && !strings.EqualFold(item.DestinationDomain, query.Domain) {
			continue
		}
		out = append(out, item)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CollectedAt.Equal(out[j].CollectedAt) {
			return out[i].ID > out[j].ID
		}
		return out[i].CollectedAt.After(out[j].CollectedAt)
	})
	return out, nil
}

func addGatewayCounts(counts *GatewayCoverageCounts, item GatewaySummaryRecord) {
	counts.Summaries++
	if item.Action == v1.GatewayActionAllowed {
		counts.Allowed++
	} else {
		counts.Blocked++
	}
	switch item.CorrelationState {
	case GatewayCorrelationMatched:
		counts.Matched++
	case GatewayCorrelationAmbiguous:
		counts.Ambiguous++
	default:
		counts.Unmatched++
	}
	if item.ContentVisibility == GatewayContentVisibilityUnknown {
		counts.ContentUnknown++
	}
}

func (m *MemoryStore) GatewayCoverage(_ context.Context, now time.Time, offlineAfter time.Duration) (GatewayCoverage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := GatewayCoverage{
		GeneratedAt: now.UTC(), WindowHours: 24,
		OfflineAfterSeconds: int64(offlineAfter.Seconds()),
		Gateways:            make([]GatewayCoverageGateway, 0),
	}
	for _, device := range m.devices {
		if device.Role != DeviceRoleGateway {
			continue
		}
		item := GatewayCoverageGateway{
			Device: device,
			Online: device.LastSeenAt != nil && now.Sub(*device.LastSeenAt) <= offlineAfter,
		}
		out.Gateways = append(out.Gateways, item)
	}
	byGateway := make(map[string]*GatewayCoverageGateway, len(out.Gateways))
	for i := range out.Gateways {
		byGateway[out.Gateways[i].ID] = &out.Gateways[i]
	}
	since := now.Add(-24 * time.Hour)
	for _, summary := range m.gatewaySummaries {
		if summary.CollectedAt.Before(since) || summary.CollectedAt.After(now.Add(5*time.Minute)) {
			continue
		}
		addGatewayCounts(&out.Totals, summary)
		if gateway := byGateway[summary.GatewayID]; gateway != nil {
			addGatewayCounts(&gateway.Counts, summary)
			if gateway.LastSummaryAt == nil || summary.CollectedAt.After(*gateway.LastSummaryAt) {
				at := summary.CollectedAt
				gateway.LastSummaryAt = &at
			}
		}
	}
	sort.Slice(out.Gateways, func(i, j int) bool {
		return out.Gateways[i].Hostname < out.Gateways[j].Hostname
	})
	return out, nil
}
