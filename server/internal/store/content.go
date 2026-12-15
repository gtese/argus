package store

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	v1 "github.com/gtese/argus/contracts/v1"
)

var (
	contentRulePattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
	contentHashPattern      = regexp.MustCompile(`^(hmac-sha256:)?[0-9a-f]{8,64}$`)
	contentAttributePattern = regexp.MustCompile(`^[A-Za-z0-9/][A-Za-z0-9._:/@-]{0,127}$`)
	contentNumberPattern    = regexp.MustCompile(`^[0-9]{1,12}$`)
)

var contentClasses = map[string]struct{}{
	"credential": {}, "credentials": {}, "password": {}, "api_key": {}, "token": {},
	"private_key": {}, "source_code": {}, "chip_rd": {}, "chip_rddata": {},
	"fingerprint": {},
}

var contentAttributeKeys = map[string]struct{}{
	"tool": {}, "capture_adapter": {}, "content_visibility": {}, "fingerprint_key_id": {},
	"rule_version": {}, "sequence": {}, "flow_source": {}, "match_count": {},
	"behavior_mode": {}, "capture_source": {},
}

func ValidateContentMatch(event v1.Event) error {
	if event.Kind != v1.EventKindContentMatch {
		return nil
	}
	if event.Content == nil || event.Content.Visibility != v1.VisibilityScanned {
		return fmt.Errorf("%w: scanned content evidence is required", ErrInvalidEvidence)
	}
	evidence := event.Content
	if _, ok := contentClasses[evidence.ContentType]; !ok {
		return fmt.Errorf("%w: unsupported content_type", ErrInvalidEvidence)
	}
	if evidence.MatchCount < 1 || evidence.MatchCount > 1_000_000 {
		return fmt.Errorf("%w: match_count out of range", ErrInvalidEvidence)
	}
	if len(evidence.RuleIDs) == 0 || len(evidence.RuleIDs) > 64 {
		return fmt.Errorf("%w: rule_ids must contain 1..64 entries", ErrInvalidEvidence)
	}
	for _, id := range evidence.RuleIDs {
		if !contentRulePattern.MatchString(id) {
			return fmt.Errorf("%w: invalid rule_id", ErrInvalidEvidence)
		}
	}
	if evidence.MaskedHash != "" && !contentHashPattern.MatchString(evidence.MaskedHash) {
		return fmt.Errorf("%w: masked_hash must be a digest, not content", ErrInvalidEvidence)
	}
	if event.Flow == nil {
		return fmt.Errorf("%w: flow evidence is required", ErrInvalidEvidence)
	}
	if _, err := netip.ParseAddr(event.Flow.DestinationIP); err != nil {
		return fmt.Errorf("%w: destination_ip is invalid", ErrInvalidEvidence)
	}
	if event.Actor == nil || event.Process == nil {
		return fmt.Errorf("%w: actor and process evidence are required", ErrInvalidEvidence)
	}
	// The signed process behavior is preserved separately. Content findings
	// must not copy argv because users often place request bodies or payloads
	// directly on the command line.
	if len(event.Process.Args) != 0 {
		return fmt.Errorf("%w: process arguments must be omitted from content.match events", ErrInvalidEvidence)
	}
	for key, value := range event.Attributes {
		if _, ok := contentAttributeKeys[key]; !ok {
			return fmt.Errorf("%w: attribute %q is not allowed for content evidence", ErrInvalidEvidence, key)
		}
		valid := contentAttributePattern.MatchString(value)
		if key == "sequence" || key == "match_count" {
			valid = contentNumberPattern.MatchString(value)
		}
		if !valid {
			return fmt.Errorf("%w: attribute %q is invalid", ErrInvalidEvidence, key)
		}
	}
	return nil
}

func ValidateContentClassification(event v1.Event, classification string) error {
	if event.Kind == v1.EventKindContentMatch && classification != "external" {
		return fmt.Errorf("%w: content.match requires a server-classified external destination", ErrInvalidEvidence)
	}
	return nil
}

func contentSeverity(contentType string) string {
	switch contentType {
	case "credential", "credentials", "password", "api_key", "token", "private_key":
		return "critical"
	case "source_code", "chip_rd", "chip_rddata":
		return "high"
	default:
		return "medium"
	}
}

func contentDedupeKey(event v1.Event) string {
	actor, process := "", ""
	if event.Actor != nil {
		actor = event.Actor.Username
		if actor == "" {
			actor = fmt.Sprintf("uid:%d", event.Actor.EUID)
		}
	}
	if event.Process != nil {
		process = event.Process.Executable
	}
	rules := append([]string(nil), event.Content.RuleIDs...)
	sort.Strings(rules)
	return alertDedupeKey(
		event.DeviceID, actor, process, event.Flow.DestinationIP,
		event.Flow.Domain+"\x00"+event.Content.ContentType+"\x00"+strings.Join(rules, ","),
	)
}

func newContentAlert(id, key string, event v1.Event, actor, process string, now time.Time) Alert {
	rules := append([]string(nil), event.Content.RuleIDs...)
	sort.Strings(rules)
	destination := event.Flow.Domain
	if destination == "" {
		destination = event.Flow.DestinationIP
	}
	return Alert{
		ID: id, DedupeKey: key, Kind: "content_match", Severity: contentSeverity(event.Content.ContentType),
		Status: "open", Title: "Sensitive outbound content detected: " + event.Content.ContentType,
		Message:  fmt.Sprintf("%s via %s (%s), rules: %s", destination, process, event.Flow.DestinationIP, strings.Join(rules, ", ")),
		DeviceID: event.DeviceID, Actor: actor, Process: process,
		DestinationIP: event.Flow.DestinationIP, DestinationDomain: event.Flow.Domain,
		FirstSeenAt: now, LastSeenAt: now, OccurrenceCount: 1,
		LastEventID: event.ID, CreatedAt: now, UpdatedAt: now,
	}
}

func upsertContentAlertTx(ctx context.Context, tx pgx.Tx, event v1.Event, now time.Time) error {
	actor, process := "", ""
	if event.Actor != nil {
		actor = event.Actor.Username
		if actor == "" {
			actor = fmt.Sprintf("uid:%d", event.Actor.EUID)
		}
	}
	if event.Process != nil {
		process = event.Process.Executable
	}
	key := contentDedupeKey(event)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, key); err != nil {
		return err
	}
	var existingID string
	err := tx.QueryRow(ctx, `
		SELECT id::text FROM alerts
		WHERE dedupe_key=$1 AND kind='content_match' AND status <> 'closed' AND last_seen_at >= $2
		ORDER BY last_seen_at DESC LIMIT 1 FOR UPDATE`,
		key, now.Add(-5*time.Minute)).Scan(&existingID)
	if err == nil {
		_, err = tx.Exec(ctx, `
			UPDATE alerts
			SET last_seen_at=$2, occurrence_count=occurrence_count+1,
			    last_event_id=$3::uuid, updated_at=$2
			WHERE id=$1::uuid`, existingID, now, event.ID)
		return err
	}
	if err != pgx.ErrNoRows {
		return err
	}
	id, err := newUUID()
	if err != nil {
		return err
	}
	alert := newContentAlert(id, key, event, actor, process, now)
	_, err = tx.Exec(ctx, `
		INSERT INTO alerts(
			id, dedupe_key, kind, severity, status, title, message, device_id,
			actor, process, destination_ip, destination_domain, first_seen_at,
			last_seen_at, occurrence_count, last_event_id, created_at, updated_at
		) VALUES (
			$1::uuid, $2, $3, $4, $5, $6, $7, $8::uuid,
			$9, $10, $11::inet, $12, $13, $14, $15, $16::uuid, $17, $18
		)`,
		alert.ID, alert.DedupeKey, alert.Kind, alert.Severity, alert.Status,
		alert.Title, alert.Message, alert.DeviceID, alert.Actor, alert.Process,
		alert.DestinationIP, alert.DestinationDomain, alert.FirstSeenAt,
		alert.LastSeenAt, alert.OccurrenceCount, alert.LastEventID,
		alert.CreatedAt, alert.UpdatedAt)
	return err
}
