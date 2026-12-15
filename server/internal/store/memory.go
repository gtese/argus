package store

import (
	"context"
	"sync"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

type memoryBatch struct {
	deviceID string
	hash     string
}

type memoryChain struct {
	lastHash     string
	lastSequence uint64
}

type MemoryStore struct {
	mu          sync.Mutex
	admins      map[string]LocalAdmin
	sessions    map[string]Session
	tokens      map[string]EnrollmentToken
	devices     map[string]Device
	batches     map[string]memoryBatch
	chains      map[string]memoryChain
	events      []EventRecord
	eventIDs    map[string]struct{}
	audits      []AuditRecord
	unavailable error
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		admins:   make(map[string]LocalAdmin),
		sessions: make(map[string]Session),
		tokens:   make(map[string]EnrollmentToken),
		devices:  make(map[string]Device),
		batches:  make(map[string]memoryBatch),
		chains:   make(map[string]memoryChain),
		eventIDs: make(map[string]struct{}),
	}
}

func (m *MemoryStore) Ping(context.Context) error { return m.unavailable }

func (m *MemoryStore) EnsureLocalAdmin(_ context.Context, admin LocalAdmin) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.admins[admin.Username]; ok {
		if existing.PasswordHash != admin.PasswordHash {
			return ErrBatchConflict
		}
		return nil
	}
	m.admins[admin.Username] = admin
	return nil
}

func (m *MemoryStore) GetLocalAdmin(_ context.Context, username string) (LocalAdmin, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	admin, ok := m.admins[username]
	if !ok {
		return LocalAdmin{}, ErrNotFound
	}
	return admin, nil
}

func (m *MemoryStore) CreateSession(_ context.Context, session Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[session.TokenHash] = session
	return nil
}

func (m *MemoryStore) GetSession(_ context.Context, tokenHash string) (Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	session, ok := m.sessions[tokenHash]
	if !ok || !session.ExpiresAt.After(time.Now()) {
		return Session{}, ErrNotFound
	}
	return session, nil
}

func (m *MemoryStore) DeleteSession(_ context.Context, tokenHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, tokenHash)
	return nil
}

func (m *MemoryStore) DeleteExpiredSessions(_ context.Context, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key, session := range m.sessions {
		if !session.ExpiresAt.After(now) {
			delete(m.sessions, key)
		}
	}
	return nil
}

func (m *MemoryStore) CreateEnrollmentToken(_ context.Context, token EnrollmentToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokens[token.TokenHash] = token
	return nil
}

func (m *MemoryStore) EnrollDevice(_ context.Context, tokenHash string, device Device, now time.Time) (Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	token, ok := m.tokens[tokenHash]
	if !ok || token.UsedAt != nil || !token.ExpiresAt.After(now) {
		return Device{}, ErrTokenUnavailable
	}
	if _, exists := m.devices[device.ID]; exists {
		return Device{}, ErrBatchConflict
	}
	m.devices[device.ID] = device
	token.UsedAt = &now
	token.DeviceID = &device.ID
	m.tokens[tokenHash] = token
	m.chains[device.ID] = memoryChain{}
	return device, nil
}

func (m *MemoryStore) GetDevice(_ context.Context, id string) (Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	device, ok := m.devices[id]
	if !ok {
		return Device{}, ErrNotFound
	}
	return device, nil
}

func (m *MemoryStore) ListDevices(context.Context) ([]Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Device, 0, len(m.devices))
	for _, device := range m.devices {
		out = append(out, device)
	}
	return out, nil
}

func (m *MemoryStore) AcceptBatch(_ context.Context, deviceID string, batch v1.Batch, receivedAt time.Time) (AcceptResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	chainHash, err := v1.ChainHash(batch.PrevChainHash, batch.Events)
	if err != nil || chainHash != batch.BatchHash {
		return AcceptResult{}, ErrChainMismatch
	}
	if existing, ok := m.batches[batch.BatchID]; ok {
		if existing.deviceID != deviceID || existing.hash != batch.BatchHash {
			return AcceptResult{}, ErrBatchConflict
		}
		return AcceptResult{Replayed: true}, nil
	}
	chain := m.chains[deviceID]
	if batch.PrevChainHash != chain.lastHash {
		return AcceptResult{}, ErrChainMismatch
	}
	last := chain.lastSequence
	for _, event := range batch.Events {
		if event.DeviceID != deviceID || event.Sequence <= last {
			return AcceptResult{}, ErrChainMismatch
		}
		last = event.Sequence
	}
	for _, event := range batch.Events {
		if _, exists := m.eventIDs[event.ID]; exists {
			return AcceptResult{}, ErrBatchConflict
		}
	}
	m.batches[batch.BatchID] = memoryBatch{deviceID: deviceID, hash: batch.BatchHash}
	for _, event := range batch.Events {
		event.ReceivedAt = nil
		m.events = append(m.events, EventRecord{Event: event, ReceivedAt: receivedAt})
		m.eventIDs[event.ID] = struct{}{}
	}
	m.chains[deviceID] = memoryChain{lastHash: batch.BatchHash, lastSequence: last}
	if device, ok := m.devices[deviceID]; ok {
		t := receivedAt
		device.LastSeenAt = &t
		m.devices[deviceID] = device
	}
	return AcceptResult{Inserted: len(batch.Events)}, nil
}

func (m *MemoryStore) ListEvents(_ context.Context, deviceID string, limit int) ([]EventRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]EventRecord, 0, limit)
	for i := len(m.events) - 1; i >= 0 && len(out) < limit; i-- {
		if deviceID == "" || m.events[i].Event.DeviceID == deviceID {
			out = append(out, m.events[i])
		}
	}
	return out, nil
}

func (m *MemoryStore) WriteAudit(_ context.Context, audit AuditRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, audit)
	return nil
}
