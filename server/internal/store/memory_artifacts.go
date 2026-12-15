package store

import (
	"context"
	"encoding/json"
	"sort"
	"time"
)

func (m *MemoryStore) SaveFingerprintBundle(_ context.Context, bundle FingerprintBundle) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.fingerprints {
		if existing.Version == bundle.Version {
			return ErrConflict
		}
	}
	m.fingerprints[bundle.ID] = bundle
	m.fingerprintOrder = append(m.fingerprintOrder, bundle.ID)
	return nil
}

func (m *MemoryStore) ListFingerprintBundles(_ context.Context, limit int) ([]FingerprintBundle, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ordered := append([]string(nil), m.fingerprintOrder...)
	sort.SliceStable(ordered, func(i, j int) bool {
		left, right := m.fingerprints[ordered[i]], m.fingerprints[ordered[j]]
		if !left.IssuedAt.Equal(right.IssuedAt) {
			return left.IssuedAt.After(right.IssuedAt)
		}
		return left.Version > right.Version
	})
	out := make([]FingerprintBundle, 0, min(limit, len(ordered)))
	for _, id := range ordered {
		if len(out) == limit {
			break
		}
		bundle := m.fingerprints[id]
		bundle.Digests = nil
		out = append(out, bundle)
	}
	return out, nil
}

func (m *MemoryStore) CountArchiveCandidates(_ context.Context, cutoff time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var count int64
	for _, record := range m.events {
		if record.Event.CollectedAt.Before(cutoff) {
			count++
		}
	}
	return count, nil
}

func (m *MemoryStore) CurrentFingerprintBundle(context.Context) (FingerprintBundle, error) {
	bundles, _ := m.ListFingerprintBundles(context.Background(), 1)
	if len(bundles) == 0 {
		return FingerprintBundle{}, ErrNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, bundle := range m.fingerprints {
		if bundle.Version == bundles[0].Version {
			return bundle, nil
		}
	}
	return FingerprintBundle{}, ErrNotFound
}

func (m *MemoryStore) ArchiveCandidates(_ context.Context, cutoff time.Time, limit int) ([]ArchivedEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	type indexed struct {
		index int
		event ArchivedEvent
	}
	var candidates []indexed
	for i, record := range m.events {
		if !record.Event.CollectedAt.Before(cutoff) {
			continue
		}
		raw, err := json.Marshal(record.Event)
		if err != nil {
			return nil, err
		}
		candidates = append(candidates, indexed{index: i, event: ArchivedEvent{
			EventID: record.Event.ID, DeviceID: record.Event.DeviceID,
			Sequence: int64(record.Event.Sequence), Kind: string(record.Event.Kind),
			CollectedAt: record.Event.CollectedAt, ReceivedAt: record.ReceivedAt,
			Classification: record.Classification, EventJSON: raw,
		}})
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].event.CollectedAt.Equal(candidates[j].event.CollectedAt) {
			return candidates[i].event.EventID < candidates[j].event.EventID
		}
		return candidates[i].event.CollectedAt.Before(candidates[j].event.CollectedAt)
	})
	if len(candidates) > limit {
		candidates = candidates[:limit]
	}
	out := make([]ArchivedEvent, len(candidates))
	for i := range candidates {
		out[i] = candidates[i].event
	}
	return out, nil
}

func (m *MemoryStore) LastArchiveChainHash(context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var latest *ArchiveSegment
	for i := range m.archives {
		segment := m.archives[i]
		if latest == nil || segment.CreatedAt.After(latest.CreatedAt) {
			latest = &segment
		}
	}
	if latest == nil {
		return "", nil
	}
	return latest.ChainHash, nil
}

func (m *MemoryStore) CommitArchive(_ context.Context, segment ArchiveSegment, events []ArchivedEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids := make(map[string]struct{}, len(events))
	for _, event := range events {
		ids[event.EventID] = struct{}{}
	}
	found := 0
	for _, record := range m.events {
		if _, exists := ids[record.Event.ID]; exists {
			found++
		}
	}
	if found != len(ids) {
		return ErrConflict
	}
	kept := m.events[:0]
	for _, record := range m.events {
		if _, remove := ids[record.Event.ID]; !remove {
			kept = append(kept, record)
		} else {
			delete(m.eventIDs, record.Event.ID)
		}
	}
	m.events = kept
	m.archives[segment.ID] = segment
	m.archiveOrder = append(m.archiveOrder, segment.ID)
	m.audits = append(m.audits, AuditRecord{
		Actor: "archive-worker", Action: "archive.commit", Target: segment.ID,
		Result: "allowed", OccurredAt: segment.CreatedAt,
		Details: map[string]any{"file_name": segment.FileName, "event_count": segment.EventCount},
	})
	return nil
}

func (m *MemoryStore) ListArchiveSegments(_ context.Context, limit int) ([]ArchiveSegment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ArchiveSegment, 0, min(limit, len(m.archiveOrder)))
	ordered := append([]string(nil), m.archiveOrder...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return m.archives[ordered[i]].CreatedAt.After(m.archives[ordered[j]].CreatedAt)
	})
	for _, id := range ordered {
		if len(out) == limit {
			break
		}
		out = append(out, m.archives[id])
	}
	return out, nil
}

func (m *MemoryStore) ListUnverifiedArchiveSegments(_ context.Context, limit int) ([]ArchiveSegment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ArchiveSegment, 0, min(limit, len(m.archiveOrder)))
	for _, id := range m.archiveOrder {
		segment := m.archives[id]
		if segment.VerifiedAt == nil && segment.PurgedAt == nil {
			out = append(out, segment)
			if len(out) == limit {
				break
			}
		}
	}
	return out, nil
}

func (m *MemoryStore) GetArchiveSegment(_ context.Context, id string) (ArchiveSegment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	segment, ok := m.archives[id]
	if !ok {
		return ArchiveSegment{}, ErrNotFound
	}
	return segment, nil
}

func (m *MemoryStore) MarkArchiveVerified(_ context.Context, id string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	segment, ok := m.archives[id]
	if !ok || segment.PurgedAt != nil {
		return ErrNotFound
	}
	segment.VerifiedAt = &now
	m.archives[id] = segment
	return nil
}

func (m *MemoryStore) ArchiveSegmentsToPurge(_ context.Context, before time.Time, limit int) ([]ArchiveSegment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []ArchiveSegment
	for _, id := range m.archiveOrder {
		segment := m.archives[id]
		if segment.PurgedAt == nil && segment.LastCollectedAt.Before(before) {
			out = append(out, segment)
			if len(out) == limit {
				break
			}
		}
	}
	return out, nil
}

func (m *MemoryStore) MarkArchiveSegmentsPurged(_ context.Context, ids []string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, id := range ids {
		segment, ok := m.archives[id]
		if !ok || segment.PurgedAt != nil {
			return ErrConflict
		}
		segment.PurgedAt = &now
		m.archives[id] = segment
	}
	m.audits = append(m.audits, AuditRecord{
		Actor: "archive-worker", Action: "archive.purge", Target: "retention-window",
		Result: "allowed", OccurredAt: now, Details: map[string]any{"count": len(ids)},
	})
	return nil
}

func (m *MemoryStore) ArchiveMetrics(context.Context) (ArchiveMetrics, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	metrics := ArchiveMetrics{OnlineEvents: int64(len(m.events))}
	for _, record := range m.events {
		t := record.Event.CollectedAt
		if metrics.OldestOnline == nil || t.Before(*metrics.OldestOnline) {
			value := t
			metrics.OldestOnline = &value
		}
		if metrics.NewestOnline == nil || t.After(*metrics.NewestOnline) {
			value := t
			metrics.NewestOnline = &value
		}
	}
	for _, segment := range m.archives {
		if segment.PurgedAt != nil {
			metrics.PurgedSegments++
			continue
		}
		metrics.Segments++
		metrics.ArchivedEvents += segment.EventCount
		if segment.VerifiedAt == nil {
			metrics.UnverifiedSegments++
		}
	}
	if len(m.archiveRuns) > 0 {
		last := m.archiveRuns[len(m.archiveRuns)-1]
		metrics.LastRun = &last
	}
	return metrics, nil
}

func (m *MemoryStore) SaveArchiveRun(_ context.Context, run ArchiveRun) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	run.ID = int64(len(m.archiveRuns) + 1)
	m.archiveRuns = append(m.archiveRuns, run)
	return run.ID, nil
}
