package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func TestPostgresStoreIntegration(t *testing.T) {
	dsn := os.Getenv("ARGUS_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("ARGUS_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	repository, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	suffixBytes := make([]byte, 6)
	_, _ = rand.Read(suffixBytes)
	suffix := hex.EncodeToString(suffixBytes)
	adminName := "argus_test_" + suffix
	if err := repository.EnsureLocalAdmin(ctx, LocalAdmin{
		Username: adminName, PasswordHash: "$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA",
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	oidcSession := Session{
		TokenHash: "oidc-session-" + suffix, Username: "oidc-admin-" + suffix,
		AuthMethod: "oidc", Subject: "subject-" + suffix, ExpiresAt: now.Add(time.Hour),
	}
	if err := repository.CreateSession(ctx, oidcSession); err != nil {
		t.Fatalf("create OIDC session without local admin FK: %v", err)
	}
	loadedSession, err := repository.GetSession(ctx, oidcSession.TokenHash)
	if err != nil || loadedSession.AuthMethod != "oidc" || loadedSession.Subject != oidcSession.Subject || loadedSession.Username != oidcSession.Username {
		t.Fatalf("GetSession = %#v, %v", loadedSession, err)
	}
	tokenHash := "token-" + suffix
	if err := repository.CreateEnrollmentToken(ctx, EnrollmentToken{
		TokenHash: tokenHash, Label: "integration", CreatedBy: oidcSession.Username, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	deviceID := "0190f5be-6c00-7000-8000-" + fmt.Sprintf("%012x", now.UnixNano())[:12]
	device, err := repository.EnrollDevice(ctx, tokenHash, Device{
		ID: deviceID, Hostname: "test-" + suffix, IP: "172.16.50.135", AgentVersion: "0.1.0",
		PublicKeyPEM: "test-key", CertificateFingerprint: "fingerprint", EnrolledAt: now,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	event := v1.Event{
		ID:            "0190f5be-6c00-7001-8000-" + fmt.Sprintf("%012x", now.UnixNano())[:12],
		SchemaVersion: v1.SchemaVersion, DeviceID: device.ID, Sequence: 1, CollectedAt: now,
		ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindClientHeartbeat,
		Host: v1.Host{Hostname: device.Hostname, IP: device.IP},
	}
	hash, err := v1.ChainHash("", []v1.Event{event})
	if err != nil {
		t.Fatal(err)
	}
	batch := v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "batch-" + suffix, DeviceID: device.ID,
		BatchHash: hash, Signature: "test-signature", Events: []v1.Event{event},
	}
	result, err := repository.AcceptBatch(ctx, device.ID, batch, now)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 1 || result.Replayed {
		t.Fatalf("first AcceptBatch = %#v", result)
	}
	result, err = repository.AcceptBatch(ctx, device.ID, batch, now)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Replayed || result.Inserted != 0 {
		t.Fatalf("replayed AcceptBatch = %#v", result)
	}
	event2 := event
	event2.Sequence = 2
	event2.ID = "0190f5be-6c00-7002-8000-" + fmt.Sprintf("%012x", now.UnixNano())[:12]
	// Reusing event.ID with a different batch must fail and roll back the chain.
	event2.ID = event.ID
	conflictHash, err := v1.ChainHash(hash, []v1.Event{event2})
	if err != nil {
		t.Fatal(err)
	}
	_, err = repository.AcceptBatch(ctx, device.ID, v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "conflict-" + suffix, DeviceID: device.ID,
		PrevChainHash: hash, BatchHash: conflictHash, Signature: "signature", Events: []v1.Event{event2},
	}, now.Add(time.Second))
	if err != ErrBatchConflict {
		t.Fatalf("conflicting AcceptBatch error = %v, want ErrBatchConflict", err)
	}
	event3 := event2
	event3.ID = "0190f5be-6c00-7002-8000-" + fmt.Sprintf("%012x", now.UnixNano())[:12]
	event3.CollectedAt = now.Add(time.Second)
	hash3, err := v1.ChainHash(hash, []v1.Event{event3})
	if err != nil {
		t.Fatalf("recovery hash = %q, err = %v", hash3, err)
	}
	result, err = repository.AcceptBatch(ctx, device.ID, v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "recovery-" + suffix, DeviceID: device.ID,
		PrevChainHash: hash, BatchHash: hash3, Signature: "signature", Events: []v1.Event{event3},
	}, now.Add(2*time.Second))
	if err != nil || result.Inserted != 1 {
		t.Fatalf("recovery AcceptBatch = %#v, err = %v", result, err)
	}
	events, err := repository.ListEvents(ctx, device.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 {
		t.Fatalf("heartbeats appeared in audit-visible events: %#v", events)
	}
	internalEvents, _, err := repository.ListEventsPage(ctx, EventQuery{
		DeviceID: device.ID, Kind: string(v1.EventKindClientHeartbeat),
		Limit: 10, IncludeInternal: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(internalEvents) != 2 || internalEvents[0].Event.ID != event3.ID {
		t.Fatalf("internal heartbeat events = %#v", internalEvents)
	}

	for _, rule := range []DestinationRule{
		{RuleType: "cidr", Value: "172.16.0.0/16", Reason: "internal", CreatedBy: adminName, CreatedAt: now},
		{RuleType: "domain", Value: "*.openai.com", Reason: "approved", CreatedBy: adminName, CreatedAt: now},
	} {
		if _, err := repository.CreateDestinationRule(ctx, rule); err != nil {
			t.Fatal(err)
		}
	}
	makeNetwork := func(sequence uint64, suffixID, ip, domain string, at time.Time) v1.Event {
		return v1.Event{
			ID: "0190f5be-6c00-7003-8000-" + suffixID, SchemaVersion: v1.SchemaVersion,
			DeviceID: device.ID, Sequence: sequence, CollectedAt: at,
			ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindNetworkConnect,
			Host:    v1.Host{Hostname: device.Hostname, IP: device.IP},
			Actor:   &v1.Actor{Username: "alice", UID: 1000, EUID: 1000},
			Process: &v1.Process{PPID: 1, PID: 99, Executable: "/usr/bin/curl"},
			Flow:    &v1.Flow{DestinationIP: ip, DestinationPort: 443, Protocol: "tcp", Domain: domain},
		}
	}
	internalByIP := makeNetwork(3, "000000007001", "172.16.2.3", "outside.example", now.Add(3*time.Second))
	internalByDomain := makeNetwork(4, "000000007002", "1.1.1.1", "api.openai.com", now.Add(3*time.Second))
	external1 := makeNetwork(5, "000000007003", "8.8.8.8", "", now.Add(3*time.Second))
	external2 := makeNetwork(6, "000000007004", "8.8.8.8", "", now.Add(3*time.Second))
	networkHash, err := v1.ChainHash(hash3, []v1.Event{internalByIP, internalByDomain, external1, external2})
	if err != nil {
		t.Fatal(err)
	}
	networkBatch := v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "network-" + suffix, DeviceID: device.ID,
		PrevChainHash: hash3, BatchHash: networkHash, Signature: "test-signature",
		Events: []v1.Event{internalByIP, internalByDomain, external1, external2},
	}
	result, err = repository.AcceptBatch(ctx, device.ID, networkBatch, now.Add(3*time.Second))
	if err != nil || result.Inserted != 4 {
		t.Fatalf("network AcceptBatch = %#v, %v", result, err)
	}
	rawRows, err := repository.pool.Query(ctx, `SELECT event_json FROM events WHERE batch_id=$1 ORDER BY sequence`, networkBatch.BatchID)
	if err != nil {
		t.Fatal(err)
	}
	var rawNetworkEvents []v1.Event
	for rawRows.Next() {
		var raw []byte
		if err := rawRows.Scan(&raw); err != nil {
			rawRows.Close()
			t.Fatal(err)
		}
		var event v1.Event
		if err := json.Unmarshal(raw, &event); err != nil {
			rawRows.Close()
			t.Fatal(err)
		}
		rawNetworkEvents = append(rawNetworkEvents, event)
	}
	rawRows.Close()
	recomputed, err := v1.ChainHash(hash3, rawNetworkEvents)
	if err != nil || recomputed != networkHash {
		t.Fatalf("stored raw events no longer match signed chain: %s != %s (%v)", recomputed, networkHash, err)
	}
	alerts, err := repository.ListAlerts(ctx, "open", 10)
	if err != nil {
		t.Fatal(err)
	}
	var matching []Alert
	for _, alert := range alerts {
		if alert.DeviceID == device.ID {
			matching = append(matching, alert)
		}
	}
	if len(matching) != 1 || matching[0].OccurrenceCount != 2 || matching[0].DestinationIP != "8.8.8.8" {
		t.Fatalf("external alert = %#v", matching)
	}
	firstAlertID := matching[0].ID
	external3 := makeNetwork(7, "000000007005", "8.8.8.8", "", now.Add(10*time.Minute))
	outsideHash, err := v1.ChainHash(networkHash, []v1.Event{external3})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.AcceptBatch(ctx, device.ID, v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "outside-window-" + suffix, DeviceID: device.ID,
		PrevChainHash: networkHash, BatchHash: outsideHash, Signature: "test-signature",
		Events: []v1.Event{external3},
	}, now.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	alerts, err = repository.ListAlerts(ctx, "open", 10)
	if err != nil {
		t.Fatal(err)
	}
	matching = matching[:0]
	for _, alert := range alerts {
		if alert.DeviceID == device.ID {
			matching = append(matching, alert)
		}
	}
	if len(matching) != 2 {
		t.Fatalf("alerts outside five-minute window = %#v", matching)
	}
	acked, err := repository.AcknowledgeAlert(ctx, firstAlertID, "admin", "investigating", now.Add(11*time.Minute))
	if err != nil || acked.Status != "acknowledged" {
		t.Fatalf("AcknowledgeAlert = %#v, %v", acked, err)
	}
	closed, err := repository.CloseAlert(ctx, firstAlertID, "admin", "reviewed", now.Add(12*time.Minute))
	if err != nil || closed.Status != "closed" {
		t.Fatalf("CloseAlert = %#v, %v", closed, err)
	}
	var transitionCount int
	if err := repository.pool.QueryRow(ctx, `SELECT count(*) FROM alert_transitions WHERE alert_id=$1::uuid`, firstAlertID).Scan(&transitionCount); err != nil {
		t.Fatal(err)
	}
	if transitionCount != 2 {
		t.Fatalf("alert transition count = %d", transitionCount)
	}
	allEvents, err := repository.ListEvents(ctx, device.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	decisions := map[string]string{}
	for _, record := range allEvents {
		if record.Event.Flow != nil {
			decisions[record.Event.ID] = record.Event.Flow.WhitelistDecision
		}
	}
	if decisions[internalByIP.ID] != "internal" || decisions[internalByDomain.ID] != "internal" || decisions[external1.ID] != "external" {
		t.Fatalf("stored whitelist decisions = %#v", decisions)
	}

	delayedBase := fmt.Sprintf("%012x", now.UnixNano())[:8]
	delayed1 := makeNetwork(8, delayedBase+"7006", "9.9.9.9", "", now.Add(20*time.Minute))
	delayed2 := makeNetwork(9, delayedBase+"7007", "9.9.9.9", "", now.Add(30*time.Minute))
	delayedHash, err := v1.ChainHash(outsideHash, []v1.Event{delayed1, delayed2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.AcceptBatch(ctx, device.ID, v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "delayed-" + suffix, DeviceID: device.ID,
		PrevChainHash: outsideHash, BatchHash: delayedHash, Signature: "test-signature",
		Events: []v1.Event{delayed1, delayed2},
	}, now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	var delayedAlertCount int
	var delayedFirstSeen time.Time
	if err := repository.pool.QueryRow(ctx, `
		SELECT count(*), min(first_seen_at)
		FROM alerts
		WHERE device_id=$1::uuid AND host(destination_ip)='9.9.9.9'`,
		device.ID).Scan(&delayedAlertCount, &delayedFirstSeen); err != nil {
		t.Fatal(err)
	}
	if delayedAlertCount != 2 || !delayedFirstSeen.Equal(now.Add(20*time.Minute)) {
		t.Fatalf("delayed alerts count=%d first_seen=%s, want 2 at %s",
			delayedAlertCount, delayedFirstSeen, now.Add(20*time.Minute))
	}

	var referencedEventID string
	if err := repository.pool.QueryRow(ctx, `
		SELECT last_event_id::text FROM alerts WHERE id=$1::uuid`, firstAlertID).
		Scan(&referencedEventID); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.pool.Exec(ctx, `DELETE FROM events WHERE event_id=$1::uuid`, referencedEventID); err != nil {
		t.Fatalf("delete referenced event: %v", err)
	}
	var retainedLastEvent *string
	if err := repository.pool.QueryRow(ctx, `
		SELECT last_event_id::text FROM alerts WHERE id=$1::uuid`, firstAlertID).
		Scan(&retainedLastEvent); err != nil {
		t.Fatal(err)
	}
	if retainedLastEvent != nil {
		t.Fatalf("alert last_event_id after event deletion = %q, want NULL", *retainedLastEvent)
	}

	contentID := "0190f5be-6c00-7004-8000-" + fmt.Sprintf("%012x", now.UnixNano())[:12]
	contentEvent := v1.Event{
		ID: contentID, SchemaVersion: v1.SchemaVersion, DeviceID: device.ID,
		Sequence: 10, CollectedAt: now.Add(2 * time.Hour), ClockTrust: v1.ClockTrustReliable,
		Kind: v1.EventKindContentMatch, Host: v1.Host{Hostname: device.Hostname, IP: device.IP},
		Actor:   &v1.Actor{Username: "alice", UID: 1000, EUID: 1000},
		Process: &v1.Process{PPID: 1, PID: 100, Executable: "/usr/bin/curl"},
		Flow:    &v1.Flow{DestinationIP: "93.184.216.34", DestinationPort: 443, Protocol: "tcp", Domain: "example.com"},
		Content: &v1.ContentEvidence{
			Visibility: v1.VisibilityScanned, RuleIDs: []string{"private-key-pem"},
			ContentType: "private_key", MatchCount: 1, MaskedHash: "hmac-sha256:" + fmt.Sprintf("%064x", now.UnixNano()),
		},
		Attributes: map[string]string{"tool": "curl"},
	}
	contentHash, err := v1.ChainHash(delayedHash, []v1.Event{contentEvent})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.AcceptBatch(ctx, device.ID, v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "content-" + suffix, DeviceID: device.ID,
		PrevChainHash: delayedHash, BatchHash: contentHash, Signature: "test-signature",
		Events: []v1.Event{contentEvent},
	}, now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	var contentSeverity, contentMessage string
	if err := repository.pool.QueryRow(ctx, `
		SELECT severity, message FROM alerts
		WHERE device_id=$1::uuid AND kind='content_match' ORDER BY created_at DESC LIMIT 1`,
		device.ID).Scan(&contentSeverity, &contentMessage); err != nil {
		t.Fatal(err)
	}
	if contentSeverity != "critical" || !strings.Contains(contentMessage, "private-key-pem") {
		t.Fatalf("content alert severity=%q message=%q", contentSeverity, contentMessage)
	}

	contentEvent2 := contentEvent
	contentEvent2.ID = "0190f5be-6c00-7006-8000-" + fmt.Sprintf("%012x", now.UnixNano())[:12]
	contentEvent2.Sequence = contentEvent.Sequence + 1
	contentEvent2.CollectedAt = contentEvent.CollectedAt.Add(30 * time.Second)
	pageEvents := []v1.Event{contentEvent2}
	for i := 0; i < 3; i++ {
		noise := v1.Event{
			ID:            "0190f5be-6c00-7010-8000-" + fmt.Sprintf("%012x", uint64(now.UnixNano()+int64(i))&0xffffffffffff),
			SchemaVersion: v1.SchemaVersion, DeviceID: device.ID,
			Sequence: contentEvent2.Sequence + uint64(i+1), CollectedAt: now.Add(3*time.Hour + time.Duration(i)*time.Second),
			ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindProcessExec,
			Host:    v1.Host{Hostname: device.Hostname, IP: device.IP},
			Process: &v1.Process{PID: 200 + i, PPID: 1, Executable: "/usr/bin/noise"},
		}
		pageEvents = append(pageEvents, noise)
	}
	pageHash, err := v1.ChainHash(contentHash, pageEvents)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.AcceptBatch(ctx, device.ID, v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "pagination-" + suffix, DeviceID: device.ID,
		PrevChainHash: contentHash, BatchHash: pageHash, Signature: "test-signature", Events: pageEvents,
	}, now.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	firstPage, more, err := repository.ListEventsPage(ctx, EventQuery{
		DeviceID: device.ID, Kind: string(v1.EventKindContentMatch), Limit: 1,
	})
	if err != nil || len(firstPage) != 1 || !more || firstPage[0].Event.ID != contentEvent2.ID {
		t.Fatalf("first filtered page = %#v, more=%v, err=%v", firstPage, more, err)
	}
	secondPage, more, err := repository.ListEventsPage(ctx, EventQuery{
		DeviceID: device.ID, Kind: string(v1.EventKindContentMatch), Limit: 1,
		BeforeAt: firstPage[0].Event.CollectedAt, BeforeID: firstPage[0].Event.ID,
	})
	if err != nil || len(secondPage) != 1 || more || secondPage[0].Event.ID != contentEvent.ID {
		t.Fatalf("second filtered page = %#v, more=%v, err=%v", secondPage, more, err)
	}

	fingerprintID := "0190f5be-6c00-7005-8000-" + fmt.Sprintf("%012x", now.UnixNano())[:12]
	bundle := FingerprintBundle{
		ID: fingerprintID, Version: "2026.12.integration." + suffix, KeyID: "fp-key-" + suffix,
		Algorithm: "hmac-sha256-cdc-v1", IssuedAt: now,
		Digests:     []string{fmt.Sprintf("%064x", now.UnixNano()), fmt.Sprintf("%064x", now.UnixNano()+1)},
		DigestCount: 2, PayloadSHA256: fmt.Sprintf("%064x", now.UnixNano()+2),
		Signature: "test-signature", ImportedBy: adminName, ImportedAt: now,
	}
	if err := repository.SaveFingerprintBundle(ctx, bundle); err != nil {
		t.Fatal(err)
	}
	if err := repository.SaveFingerprintBundle(ctx, bundle); err != ErrConflict {
		t.Fatalf("duplicate SaveFingerprintBundle error = %v, want ErrConflict", err)
	}
	currentBundle, err := repository.CurrentFingerprintBundle(ctx)
	if err != nil || currentBundle.Version != bundle.Version || len(currentBundle.Digests) != 2 {
		t.Fatalf("CurrentFingerprintBundle = %#v, %v", currentBundle, err)
	}
	listedBundles, err := repository.ListFingerprintBundles(ctx, 10)
	if err != nil || len(listedBundles) == 0 {
		t.Fatalf("ListFingerprintBundles = %#v, %v", listedBundles, err)
	}
	for _, listed := range listedBundles {
		if len(listed.Digests) != 0 {
			t.Fatalf("admin bundle listing exposed digests: %#v", listed)
		}
	}
}

func TestPostgresRuleAlertsAndBaselinesIntegration(t *testing.T) {
	dsn := os.Getenv("ARGUS_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("ARGUS_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	repository, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	suffixBytes := make([]byte, 6)
	_, _ = rand.Read(suffixBytes)
	suffix := hex.EncodeToString(suffixBytes)
	now := time.Now().UTC().Truncate(time.Second)
	tokenHash := "rule-token-" + suffix
	if err := repository.CreateEnrollmentToken(ctx, EnrollmentToken{
		TokenHash: tokenHash, Label: "rule-test", CreatedBy: "system", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	device, err := repository.EnrollDevice(ctx, tokenHash, Device{
		ID:       "0190f5be-6c00-7100-8000-" + fmt.Sprintf("%012x", now.UnixNano())[:12],
		Hostname: "rule-" + suffix, IP: "172.16.50.135", AgentVersion: "0.2.1",
		PublicKeyPEM: "key", CertificateFingerprint: "fingerprint", EnrolledAt: now,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	baseline := RuleBaseline{
		DeviceID: device.ID, Kind: string(v1.EventKindInventorySudo),
		Payload: `{"sudo_members":"user"}`, UpdatedAt: now,
	}
	if err := repository.SaveRuleBaseline(ctx, baseline); err != nil {
		t.Fatal(err)
	}
	loadedBaseline, err := repository.GetRuleBaseline(ctx, device.ID, baseline.Kind)
	var loadedPayload, savedPayload map[string]any
	if err == nil {
		err = json.Unmarshal([]byte(loadedBaseline.Payload), &loadedPayload)
	}
	if err == nil {
		err = json.Unmarshal([]byte(baseline.Payload), &savedPayload)
	}
	if err != nil || !reflect.DeepEqual(loadedPayload, savedPayload) {
		t.Fatalf("GetRuleBaseline = %#v, %v", loadedBaseline, err)
	}

	first, err := repository.UpsertAlert(ctx, Alert{
		DedupeKey: "client_offline:" + device.ID, Kind: "client_offline", Severity: "high",
		Title: "offline", Message: "test offline", DeviceID: device.ID,
		Evidence: map[string]any{"age": 901},
	}, now, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	again, err := repository.UpsertAlert(ctx, Alert{
		DedupeKey: first.DedupeKey, Kind: first.Kind, Severity: "high",
		Title: "offline", DeviceID: device.ID, Evidence: map[string]any{"age": 961},
	}, now.Add(time.Minute), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != first.ID || again.OccurrenceCount != 1 || again.DestinationIP != "" {
		t.Fatalf("deduplicated alert = %#v, first=%#v", again, first)
	}
	if _, err := repository.CloseAlert(ctx, first.ID, "admin", "reviewed", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	closedResult, err := repository.UpsertAlert(ctx, Alert{
		DedupeKey: first.DedupeKey, Kind: first.Kind, Severity: "high", DeviceID: device.ID,
	}, now.Add(3*time.Minute), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if closedResult.ID != first.ID || closedResult.Status != "closed" {
		t.Fatalf("closed alert reopened inside window: %#v", closedResult)
	}
	reopened, err := repository.UpsertAlert(ctx, Alert{
		DedupeKey: first.DedupeKey, Kind: first.Kind, Severity: "high", DeviceID: device.ID,
	}, now.Add(10*time.Minute), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.ID == first.ID || reopened.Status != "open" {
		t.Fatalf("offline alert did not reopen after window: %#v", reopened)
	}
}
