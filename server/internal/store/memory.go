package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/eventpolicy"
)

type memoryBatch struct {
	deviceID string
	hash     string
}

type memoryChain struct {
	lastHash     string
	lastSequence uint64
}

type memoryGatewayBatch struct {
	gatewayID string
	hash      string
}

type MemoryStore struct {
	mu                sync.Mutex
	admins            map[string]LocalAdmin
	sessions          map[string]Session
	tokens            map[string]EnrollmentToken
	devices           map[string]Device
	accounts          map[accountKey]Account
	inventory         map[string]map[string]map[string]string
	ipIntelligence    map[string]IPIntelligence
	batches           map[string]memoryBatch
	chains            map[string]memoryChain
	gatewayBatches    map[string]memoryGatewayBatch
	gatewayChains     map[string]string
	gatewaySummaries  []GatewaySummaryRecord
	gatewaySummaryIDs map[string]struct{}
	events            []EventRecord
	eventIDs          map[string]struct{}
	audits            []AuditRecord
	rules             map[string]DestinationRule
	processWhitelist  map[string]ProcessWhitelistEntry
	userWhitelist     map[string]UserWhitelistEntry
	alerts            map[string]Alert
	alertOrder        []string
	transitions       []AlertTransition
	baselines         map[string]RuleBaseline
	fingerprints      map[string]FingerprintBundle
	fingerprintOrder  []string
	archives          map[string]ArchiveSegment
	archiveOrder      []string
	archiveRuns       []ArchiveRun
	unavailable       error
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		admins:            make(map[string]LocalAdmin),
		sessions:          make(map[string]Session),
		tokens:            make(map[string]EnrollmentToken),
		devices:           make(map[string]Device),
		accounts:          make(map[accountKey]Account),
		inventory:         make(map[string]map[string]map[string]string),
		ipIntelligence:    make(map[string]IPIntelligence),
		batches:           make(map[string]memoryBatch),
		chains:            make(map[string]memoryChain),
		gatewayBatches:    make(map[string]memoryGatewayBatch),
		gatewayChains:     make(map[string]string),
		gatewaySummaryIDs: make(map[string]struct{}),
		eventIDs:          make(map[string]struct{}),
		rules:             make(map[string]DestinationRule),
		userWhitelist:     make(map[string]UserWhitelistEntry),
		processWhitelist: map[string]ProcessWhitelistEntry{
			DefaultProcessWhitelistID: {
				ID: DefaultProcessWhitelistID, Executable: "/usr/sbin/chronyd",
				Label:   "Chrony time synchronization",
				Reason:  "System time synchronization client; suppress low-risk external network alerts",
				Enabled: true, CreatedBy: "system", CreatedAt: time.Unix(0, 0).UTC(),
			},
		},
		alerts:       make(map[string]Alert),
		baselines:    make(map[string]RuleBaseline),
		fingerprints: make(map[string]FingerprintBundle),
		archives:     make(map[string]ArchiveSegment),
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
	if session.AuthMethod == "" {
		session.AuthMethod = "local"
	}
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
	role, ok := NormalizeDeviceRole(token.Role)
	if !ok {
		return fmt.Errorf("invalid enrollment role %q", token.Role)
	}
	token.Role = role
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
	role, ok := NormalizeDeviceRole(token.Role)
	if !ok {
		return Device{}, fmt.Errorf("invalid stored enrollment role %q", token.Role)
	}
	device.Role = role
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

func (m *MemoryStore) RenewDeviceCertificate(_ context.Context, id, publicKeyPEM, fingerprint string, _ time.Time) (Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	device, ok := m.devices[id]
	if !ok {
		return Device{}, ErrNotFound
	}
	device.PublicKeyPEM = publicKeyPEM
	device.CertificateFingerprint = fingerprint
	m.devices[id] = device
	return device, nil
}

func (m *MemoryStore) ListDevices(context.Context) ([]Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Device, 0, len(m.devices))
	for _, device := range m.devices {
		device.Inventory = cloneInventory(m.inventory[device.ID])
		out = append(out, device)
	}
	return out, nil
}

func (m *MemoryStore) DeleteDevice(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.devices[id]; !ok {
		return ErrNotFound
	}
	return m.deleteDeviceLocked(id)
}

func (m *MemoryStore) DeleteUnobservedEnrollment(_ context.Context, tokenHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	token, ok := m.tokens[tokenHash]
	if !ok || token.DeviceID == nil {
		return nil
	}
	if _, exists := m.devices[*token.DeviceID]; !exists {
		token.DeviceID = nil
		m.tokens[tokenHash] = token
		return nil
	}
	return m.deleteDeviceLocked(*token.DeviceID)
}

func (m *MemoryStore) deleteDeviceLocked(id string) error {
	for _, batch := range m.batches {
		if batch.deviceID == id {
			return ErrConflict
		}
	}
	for _, batch := range m.gatewayBatches {
		if batch.gatewayID == id {
			return ErrConflict
		}
	}
	delete(m.devices, id)
	delete(m.chains, id)
	delete(m.gatewayChains, id)
	delete(m.inventory, id)
	for key := range m.accounts {
		if key.deviceID == id {
			delete(m.accounts, key)
		}
	}
	for hash, token := range m.tokens {
		if token.DeviceID != nil && *token.DeviceID == id {
			token.DeviceID = nil
			m.tokens[hash] = token
		}
	}
	return nil
}

func (m *MemoryStore) UpsertAccounts(_ context.Context, deviceID string, actors []*v1.Actor, at time.Time) error {
	accounts := mergeAccountActors(deviceID, "", actors, at)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.upsertAccountsLocked(deviceID, accounts)
	return nil
}

func (m *MemoryStore) upsertAccountsLocked(deviceID string, accounts []Account) {
	hostname := m.devices[deviceID].Hostname
	for _, account := range accounts {
		if hostname != "" {
			account.Hostname = hostname
		}
		key := accountKey{deviceID: account.DeviceID, uid: account.UID}
		merged := mergeAccount(m.accounts[key], account)
		if hostname != "" {
			merged.Hostname = hostname
		}
		m.accounts[key] = merged
	}
}

func (m *MemoryStore) ListAccounts(_ context.Context, query AccountQuery) ([]Account, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	limit := query.Limit
	if limit < 1 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	out := make([]Account, 0)
	for _, account := range m.accounts {
		if !accountMatchesFilter(account, query) {
			continue
		}
		out = append(out, account)
	}
	sortAccounts(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) AcceptBatch(_ context.Context, deviceID string, batch v1.Batch, receivedAt time.Time) (AcceptResult, error) {
	for _, event := range batch.Events {
		if err := ValidateContentMatch(event); err != nil {
			return AcceptResult{}, err
		}
	}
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
	rules := make([]DestinationRule, 0, len(m.rules))
	for _, rule := range m.rules {
		rules = append(rules, rule)
	}
	processWhitelist := make([]ProcessWhitelistEntry, 0, len(m.processWhitelist))
	for _, entry := range m.processWhitelist {
		processWhitelist = append(processWhitelist, entry)
	}
	whitelistSet := ProcessWhitelistSet(processWhitelist)
	userWhitelist := make([]UserWhitelistEntry, 0, len(m.userWhitelist))
	for _, entry := range m.userWhitelist {
		userWhitelist = append(userWhitelist, entry)
	}
	userWhitelistSet := UserWhitelistSet(userWhitelist)
	for _, event := range batch.Events {
		classification := ""
		if event.Flow != nil {
			classification = ClassifyDestination(event.Flow, rules)
		}
		if err := ValidateContentClassification(event, classification); err != nil {
			return AcceptResult{}, err
		}
	}
	releaseDevice, hasReleaseDevice := m.devices[deviceID]
	var rollbackAudit *AuditRecord
	if hasReleaseDevice {
		rollbackAudit = ApplyReleaseTelemetry(&releaseDevice, batch.Events, receivedAt)
	}
	m.batches[batch.BatchID] = memoryBatch{deviceID: deviceID, hash: batch.BatchHash}
	for _, event := range batch.Events {
		storedEvent := event
		storedEvent.ReceivedAt = nil
		classification := ""
		if storedEvent.Flow != nil {
			classification = ClassifyDestination(storedEvent.Flow, rules)
		}
		policy := eventpolicy.Classify(storedEvent, classification)
		internal := storedEvent.Kind == v1.EventKindClientHeartbeat
		m.events = append(m.events, EventRecord{
			Event: storedEvent, ReceivedAt: receivedAt, Classification: classification, Internal: internal,
			Origin: policy.Origin, ActorType: policy.ActorType, SecurityRelevance: policy.SecurityRelevance,
		})
		m.eventIDs[event.ID] = struct{}{}
		if key, relevant := inventorySnapshotKey(storedEvent.Kind); relevant {
			if m.inventory[deviceID] == nil {
				m.inventory[deviceID] = make(map[string]map[string]string)
			}
			m.inventory[deviceID][key] = cloneAttributes(storedEvent.Attributes)
		}
		if storedEvent.Kind == v1.EventKindNetworkConnect && storedEvent.Flow != nil && classification == "external" {
			executable := ""
			if storedEvent.Process != nil {
				executable = storedEvent.Process.Executable
			}
			actorName := ""
			if storedEvent.Actor != nil {
				actorName = storedEvent.Actor.Username
			}
			if !processAlertSuppressed(executable, whitelistSet) &&
				!UserAlertSuppressed(actorName, userWhitelistSet) {
				m.observeExternal(storedEvent, alertObservedAt(storedEvent, receivedAt))
			}
		}
		if storedEvent.Kind == v1.EventKindContentMatch {
			m.observeContent(storedEvent, alertObservedAt(storedEvent, receivedAt))
		}
		if storedEvent.Kind == v1.EventKindBrowserNavigate {
			m.observeBrowser(storedEvent, alertObservedAt(storedEvent, receivedAt), rules)
		}
	}
	m.chains[deviceID] = memoryChain{lastHash: batch.BatchHash, lastSequence: last}
	m.upsertAccountsLocked(deviceID, mergeAccountEvents(deviceID, batch.Events, receivedAt))
	if hasReleaseDevice {
		t := receivedAt
		releaseDevice.LastSeenAt = &t
		m.devices[deviceID] = releaseDevice
		if rollbackAudit != nil {
			m.audits = append(m.audits, *rollbackAudit)
		}
	}
	return AcceptResult{Inserted: len(batch.Events)}, nil
}

func (m *MemoryStore) observeExternal(event v1.Event, now time.Time) {
	actor, process := "", ""
	if event.Actor != nil {
		actor = event.Actor.Username
	}
	if event.Process != nil {
		process = event.Process.Executable
	}
	key := alertDedupeKey(event.DeviceID, actor, process, event.Flow.DestinationIP, event.Flow.Domain)
	for id, alert := range m.alerts {
		if alert.DedupeKey == key && alert.Status != "closed" && !alert.LastSeenAt.Before(now.Add(-5*time.Minute)) {
			alert.LastSeenAt = now
			alert.OccurrenceCount++
			alert.LastEventID = event.ID
			alert.UpdatedAt = now
			refreshed := newExternalAlert(alert.ID, alert.DedupeKey, event, actor, process, now)
			alert.DestinationIP = refreshed.DestinationIP
			alert.DestinationDomain = refreshed.DestinationDomain
			alert.DestinationPort = refreshed.DestinationPort
			alert.ProgramName = refreshed.ProgramName
			alert.PID = refreshed.PID
			if alert.URL == "" {
				alert.URL = refreshed.URL
				alert.URLVisibility = refreshed.URLVisibility
				alert.URLSource = refreshed.URLSource
			}
			alert.Message = refreshed.Message
			alert.Evidence = mergeAlertEvidence(alert.Evidence, refreshed.Evidence)
			storeAlertDetails(&alert)
			m.alerts[id] = alert
			return
		}
	}
	id := event.ID
	alert := newExternalAlert(id, key, event, actor, process, now)
	m.alerts[id] = alert
	m.alertOrder = append(m.alertOrder, id)
}

func (m *MemoryStore) observeContent(event v1.Event, now time.Time) {
	actor, process := "", ""
	if event.Actor != nil {
		actor = event.Actor.Username
		if actor == "" {
			actor = "uid:" + uintString(event.Actor.EUID)
		}
	}
	if event.Process != nil {
		process = event.Process.Executable
	}
	key := contentDedupeKey(event)
	for id, alert := range m.alerts {
		if alert.DedupeKey == key && alert.Kind == "content_match" && alert.Status != "closed" && !alert.LastSeenAt.Before(now.Add(-5*time.Minute)) {
			alert.LastSeenAt = now
			alert.OccurrenceCount++
			alert.LastEventID = event.ID
			alert.UpdatedAt = now
			m.alerts[id] = alert
			return
		}
	}
	id := event.ID
	m.alerts[id] = newContentAlert(id, key, event, actor, process, now)
	m.alertOrder = append(m.alertOrder, id)
}

func uintString(value uint32) string {
	if value == 0 {
		return "0"
	}
	var buf [10]byte
	i := len(buf)
	for value > 0 {
		i--
		buf[i] = byte('0' + value%10)
		value /= 10
	}
	return string(buf[i:])
}

func (m *MemoryStore) ListEvents(ctx context.Context, deviceID string, limit int) ([]EventRecord, error) {
	out, _, err := m.ListEventsPage(ctx, EventQuery{DeviceID: deviceID, Limit: limit})
	return out, err
}

func (m *MemoryStore) ListEventsPage(_ context.Context, query EventQuery) ([]EventRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	candidates := make([]EventRecord, 0)
	for _, stored := range m.events {
		if stored.Internal && !query.IncludeInternal {
			continue
		}
		if query.DeviceID != "" && stored.Event.DeviceID != query.DeviceID {
			continue
		}
		if query.Kind != "" && string(stored.Event.Kind) != query.Kind {
			continue
		}
		if query.NetworkAlertCandidates {
			external := stored.Classification == "external"
			viaProxy := stored.Event.Flow != nil && stored.Event.Flow.ViaProxy
			if !external && !viaProxy {
				continue
			}
		}
		if !eventpolicy.ScopeIncludes(stored.SecurityRelevance, query.Scope) {
			continue
		}
		record := stored
		if record.Event.Flow != nil && record.Classification != "" {
			flow := *record.Event.Flow
			flow.WhitelistDecision = record.Classification
			record.Event.Flow = &flow
		}
		candidates = append(candidates, record)
	}
	sort.Slice(candidates, func(i, j int) bool {
		left, right := candidates[i].Event, candidates[j].Event
		if !left.CollectedAt.Equal(right.CollectedAt) {
			return left.CollectedAt.After(right.CollectedAt)
		}
		return left.ID > right.ID
	})
	limit := query.Limit
	if limit < 1 {
		limit = 100
	}
	out := make([]EventRecord, 0, limit)
	hasMore := false
	for _, record := range candidates {
		if !query.BeforeAt.IsZero() {
			at := record.Event.CollectedAt
			if at.After(query.BeforeAt) || (at.Equal(query.BeforeAt) && record.Event.ID >= query.BeforeID) {
				continue
			}
		}
		if len(out) == limit {
			hasMore = true
			break
		}
		out = append(out, record)
	}
	return out, hasMore, nil
}

func (m *MemoryStore) WriteAudit(_ context.Context, audit AuditRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, audit)
	return nil
}

// Audits returns a snapshot for tests and local diagnostics.
func (m *MemoryStore) Audits() []AuditRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]AuditRecord, len(m.audits))
	copy(out, m.audits)
	return out
}

func (m *MemoryStore) ListDestinationRules(context.Context) ([]DestinationRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]DestinationRule, 0, len(m.rules))
	for _, rule := range m.rules {
		out = append(out, rule)
	}
	return out, nil
}

func (m *MemoryStore) CreateDestinationRule(_ context.Context, rule DestinationRule) (DestinationRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.rules {
		if existing.RuleType == rule.RuleType && existing.Value == rule.Value {
			return DestinationRule{}, ErrConflict
		}
	}
	if rule.ID == "" {
		id, err := newUUID()
		if err != nil {
			return DestinationRule{}, err
		}
		rule.ID = id
	}
	m.rules[rule.ID] = rule
	return rule, nil
}

func (m *MemoryStore) DeleteDestinationRule(_ context.Context, id, actor, reason string, now time.Time) (DestinationRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rule, ok := m.rules[id]
	if !ok {
		return DestinationRule{}, ErrNotFound
	}
	delete(m.rules, id)
	return rule, nil
}

func (m *MemoryStore) UpsertAlert(_ context.Context, candidate Alert, now time.Time, window time.Duration) (Alert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if candidate.DedupeKey == "" || candidate.Kind == "" {
		return Alert{}, ErrInvalidEvidence
	}
	for id, existing := range m.alerts {
		if existing.DedupeKey != candidate.DedupeKey || existing.Kind != candidate.Kind {
			continue
		}
		if existing.Status == "closed" {
			if window > 0 && !existing.UpdatedAt.Before(now.Add(-window)) {
				return existing, nil
			}
			continue
		}
		if window > 0 && existing.LastSeenAt.Before(now.Add(-window)) {
			continue
		}
		existing.LastSeenAt = now
		existing.UpdatedAt = now
		if candidate.Severity != "" {
			existing.Severity = candidate.Severity
		}
		if candidate.OccurrenceCount > 0 {
			existing.OccurrenceCount += candidate.OccurrenceCount
		}
		if candidate.Title != "" {
			existing.Title = candidate.Title
		}
		if candidate.Message != "" {
			existing.Message = candidate.Message
		}
		if candidate.Evidence != nil {
			candidate.Evidence = mergeRemoteFileEvidence(existing.Evidence, candidate.Evidence)
			existing.Evidence = cloneEvidence(candidate.Evidence)
		}
		if candidate.LastEventID != "" {
			existing.LastEventID = candidate.LastEventID
		}
		m.alerts[id] = existing
		return existing, nil
	}
	if candidate.ID == "" {
		id, err := newUUID()
		if err != nil {
			return Alert{}, err
		}
		candidate.ID = id
	}
	candidate.Status = "open"
	candidate.FirstSeenAt = now
	candidate.LastSeenAt = now
	candidate.CreatedAt = now
	candidate.UpdatedAt = now
	if candidate.OccurrenceCount <= 0 {
		candidate.OccurrenceCount = 1
	}
	candidate.Evidence = cloneEvidence(candidate.Evidence)
	m.alerts[candidate.ID] = candidate
	m.alertOrder = append(m.alertOrder, candidate.ID)
	return candidate, nil
}

func (m *MemoryStore) GetRuleBaseline(_ context.Context, deviceID, kind string) (RuleBaseline, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	value, ok := m.baselines[deviceID+"\x00"+kind]
	if !ok {
		return RuleBaseline{}, ErrNotFound
	}
	return value, nil
}

func (m *MemoryStore) SaveRuleBaseline(_ context.Context, baseline RuleBaseline) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if baseline.DeviceID == "" || baseline.Kind == "" {
		return ErrInvalidEvidence
	}
	m.baselines[baseline.DeviceID+"\x00"+baseline.Kind] = baseline
	return nil
}

func cloneEvidence(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func (m *MemoryStore) ListAlerts(_ context.Context, status string, limit int) ([]Alert, error) {
	page, err := m.ListAlertsPage(context.Background(), AlertQuery{Status: status, Limit: limit})
	return page.Alerts, err
}

func (m *MemoryStore) ListAlertsPage(_ context.Context, query AlertQuery) (AlertPage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if query.Status == "" {
		query.Status = "all"
	}
	if query.Limit <= 0 {
		query.Limit = 100
	}
	all := make([]Alert, 0, len(m.alerts))
	for _, alert := range m.alerts {
		all = append(all, normalizeAlert(alert))
	}
	facets := buildAlertFacetsForQuery(all, query)
	filtered := make([]Alert, 0, len(all))
	for _, alert := range all {
		if alertMatchesFilters(alert, query) {
			filtered = append(filtered, alert)
		}
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		return alertSortLess(filtered[i], filtered[j])
	})
	cursor, err := DecodeAlertCursor(query.Cursor)
	if err != nil {
		return AlertPage{}, err
	}
	out := make([]Alert, 0, query.Limit+1)
	for _, alert := range filtered {
		if !alertBeforeCursor(alert, cursor) {
			continue
		}
		out = append(out, alert)
		if len(out) > query.Limit {
			break
		}
	}
	page := AlertPage{Alerts: make([]Alert, 0, min(len(out), query.Limit)), Facets: facets}
	if len(out) > query.Limit {
		page.HasMore = true
		out = out[:query.Limit]
		page.Alerts = append(page.Alerts, out...)
		page.NextCursor, err = EncodeAlertCursor(out[len(out)-1])
		if err != nil {
			return AlertPage{}, err
		}
	} else {
		page.Alerts = append(page.Alerts, out...)
	}
	return page, nil
}

func (m *MemoryStore) AcknowledgeAlert(_ context.Context, id, actor, reason string, now time.Time) (Alert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	alert, ok := m.alerts[id]
	if !ok {
		return Alert{}, ErrNotFound
	}
	if alert.Status == "acknowledged" {
		return alert, nil
	}
	if alert.Status != "open" {
		return Alert{}, ErrInvalidTransition
	}
	alert.Status = "acknowledged"
	alert.UpdatedAt = now
	m.alerts[id] = alert
	m.transitions = append(m.transitions, AlertTransition{AlertID: id, FromStatus: "open", ToStatus: "acknowledged", Actor: actor, Reason: reason, OccurredAt: now})
	return alert, nil
}

func (m *MemoryStore) CloseAlert(_ context.Context, id, actor, reason string, now time.Time) (Alert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	alert, ok := m.alerts[id]
	if !ok {
		return Alert{}, ErrNotFound
	}
	if alert.Status == "closed" {
		return alert, nil
	}
	from := alert.Status
	alert.Status = "closed"
	alert.UpdatedAt = now
	m.alerts[id] = alert
	m.transitions = append(m.transitions, AlertTransition{AlertID: id, FromStatus: from, ToStatus: "closed", Actor: actor, Reason: reason, OccurredAt: now})
	return alert, nil
}

func alertDedupeKey(deviceID, actor, process, destinationIP, domain string) string {
	parts := []string{deviceID, actor, process, destinationIP, domain}
	h := sha256.New()
	for _, part := range parts {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func newExternalAlert(id, key string, event v1.Event, actor, process string, now time.Time) Alert {
	alert := Alert{
		ID: id, DedupeKey: key, Kind: "external_destination", Severity: "high", Status: "open",
		Title:    "External destination observed",
		DeviceID: event.DeviceID, Actor: actor, Process: process,
		DestinationIP: event.Flow.DestinationIP, DestinationDomain: event.Flow.Domain,
		FirstSeenAt: now, LastSeenAt: now, OccurrenceCount: 1,
		LastEventID: event.ID, CreatedAt: now, UpdatedAt: now,
	}
	populateNetworkAlertDetails(&alert, event)
	if event.Flow.ViaProxy {
		alert.Evidence["decision_basis"] = "observed_only"
		alert.Evidence["proxy_transport"] = true
		alert.Evidence["domain_source"] = event.Flow.DomainSource
		alert.Severity = "medium"
		if alert.DestinationDomain != "" {
			alert.Title = "External domain observed through proxy"
			alert.Message = fmt.Sprintf("%s via %s (proxy %s:%d)", alert.DestinationDomain, alert.ProgramName, alert.DestinationIP, alert.DestinationPort)
		} else {
			alert.Title = "Proxy connection observed; final domain unresolved"
			alert.Message = fmt.Sprintf("Connected to proxy %s:%d; no CONNECT or SNI domain was observed", alert.DestinationIP, alert.DestinationPort)
		}
	} else {
		alert.Message = alertDestinationDisplay(alert.DestinationIP, alert.DestinationDomain, alert.DestinationPort)
	}
	if alert.ProgramName != "" {
		if alert.Message != "" {
			alert.Message += " · " + alert.ProgramName
		} else {
			alert.Message = alert.ProgramName
		}
	}
	return alert
}
