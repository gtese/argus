package store

import (
	"context"
	"sort"
	"time"
)

func (m *MemoryStore) ListUserWhitelist(context.Context) ([]UserWhitelistEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]UserWhitelistEntry, 0, len(m.userWhitelist))
	for _, entry := range m.userWhitelist {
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

func (m *MemoryStore) CreateUserWhitelist(_ context.Context, entry UserWhitelistEntry) (UserWhitelistEntry, error) {
	entry, err := validateUserWhitelistEntry(entry)
	if err != nil {
		return UserWhitelistEntry{}, err
	}
	if entry.ID == "" {
		id, idErr := newUUID()
		if idErr != nil {
			return UserWhitelistEntry{}, idErr
		}
		entry.ID = id
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.userWhitelist[entry.ID]; exists {
		return UserWhitelistEntry{}, ErrConflict
	}
	key := userWhitelistKey(entry.Username)
	for _, existing := range m.userWhitelist {
		if userWhitelistKey(existing.Username) == key {
			return UserWhitelistEntry{}, ErrConflict
		}
	}
	m.userWhitelist[entry.ID] = entry
	return entry, nil
}

func (m *MemoryStore) DeleteUserWhitelist(
	_ context.Context, id, actor, reason string, now time.Time,
) (UserWhitelistDeleteResult, error) {
	reason, err := normalizeUserWhitelistDeleteReason(reason)
	if err != nil {
		return UserWhitelistDeleteResult{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.userWhitelist[id]
	if !ok {
		return UserWhitelistDeleteResult{}, ErrNotFound
	}
	delete(m.userWhitelist, id)
	_ = actor
	_ = now
	return UserWhitelistDeleteResult{Entry: entry, DeleteReason: reason}, nil
}
