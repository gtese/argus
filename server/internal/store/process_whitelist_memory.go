package store

import (
	"context"
	"sort"
	"time"
)

func (m *MemoryStore) ListProcessWhitelist(context.Context) ([]ProcessWhitelistEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ProcessWhitelistEntry, 0, len(m.processWhitelist))
	for _, entry := range m.processWhitelist {
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (m *MemoryStore) CreateProcessWhitelist(_ context.Context, entry ProcessWhitelistEntry) (ProcessWhitelistEntry, error) {
	entry, err := validateProcessWhitelistEntry(entry)
	if err != nil {
		return ProcessWhitelistEntry{}, err
	}
	if entry.ID == "" {
		id, idErr := newUUID()
		if idErr != nil {
			return ProcessWhitelistEntry{}, idErr
		}
		entry.ID = id
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.processWhitelist[entry.ID]; exists {
		return ProcessWhitelistEntry{}, ErrConflict
	}
	for _, existing := range m.processWhitelist {
		if existing.Executable == entry.Executable {
			return ProcessWhitelistEntry{}, ErrConflict
		}
	}
	m.processWhitelist[entry.ID] = entry
	return entry, nil
}

func (m *MemoryStore) DeleteProcessWhitelist(
	_ context.Context, id, actor, reason string, now time.Time,
) (ProcessWhitelistDeleteResult, error) {
	reason, err := normalizeProcessWhitelistDeleteReason(reason)
	if err != nil {
		return ProcessWhitelistDeleteResult{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.processWhitelist[id]
	if !ok {
		return ProcessWhitelistDeleteResult{}, ErrNotFound
	}
	delete(m.processWhitelist, id)
	_ = actor
	_ = now
	return ProcessWhitelistDeleteResult{Entry: entry, DeleteReason: reason}, nil
}
