package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	v1 "github.com/gtese/argus/contracts/v1"
)

func upsertBrowserAlertTx(ctx context.Context, tx pgx.Tx, event v1.Event, now time.Time, rules []DestinationRule) error {
	navigation, ok := ParseBrowserNavigation(event)
	if !ok || !browserIsExternal(navigation, rules) {
		return nil
	}
	actor := eventActorLabel(event)
	rows, err := tx.Query(ctx, `
		SELECT id::text, dedupe_key, kind, severity, status, title, message,
		       COALESCE(device_id::text, ''), actor, process,
		       COALESCE(host(destination_ip), ''),
		       destination_domain, first_seen_at, last_seen_at, occurrence_count,
		       COALESCE(last_event_id::text, ''), created_at, updated_at,
		       subject, resource, evidence
		FROM alerts
		WHERE device_id=$1::uuid AND status <> 'closed'
		  AND (last_seen_at >= $2 OR updated_at >= $2)
		  AND ($3 = '' OR actor = $3)
		ORDER BY last_seen_at DESC
		LIMIT 20 FOR UPDATE`,
		event.DeviceID, now.Add(-browserCorrelationWindow*time.Second), actor)
	if err != nil {
		return err
	}
	var candidates []Alert
	for rows.Next() {
		alert, scanErr := scanAlert(rows)
		if scanErr != nil {
			rows.Close()
			return scanErr
		}
		candidates = append(candidates, alert)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	var chosen *Alert
	var fallback []Alert
	for index := range candidates {
		candidate := &candidates[index]
		if !browserMatchesAlertProcess(*candidate, navigation, event) {
			continue
		}
		if strings.EqualFold(candidate.DestinationDomain, navigation.Domain) {
			if chosen == nil || candidate.LastSeenAt.After(chosen.LastSeenAt) {
				chosen = candidate
			}
			continue
		}
		if candidate.Kind == "external_destination" {
			fallback = append(fallback, *candidate)
		}
	}
	if chosen == nil && len(fallback) == 1 {
		chosen = &fallback[0]
	}
	if chosen != nil {
		applyBrowserNavigation(chosen, navigation, event, now)
		evidence, marshalErr := json.Marshal(chosen.Evidence)
		if marshalErr != nil {
			return marshalErr
		}
		if chosen.Kind == "browser_external_navigation" {
			_, err = tx.Exec(ctx, `
				UPDATE alerts
				SET updated_at=$2, last_seen_at=$2,
				    occurrence_count=occurrence_count+1, message=$3,
				    destination_domain=CASE WHEN destination_domain='' THEN $4 ELSE destination_domain END,
				    evidence=$5::jsonb
				WHERE id=$1::uuid`,
				chosen.ID, now, chosen.Message, navigation.Domain, evidence)
		} else {
			_, err = tx.Exec(ctx, `
				UPDATE alerts
				SET updated_at=$2,
				    destination_domain=CASE WHEN destination_domain='' THEN $3 ELSE destination_domain END,
				    evidence=evidence || $4::jsonb
				WHERE id=$1::uuid`,
				chosen.ID, now, navigation.Domain, evidence)
		}
		return err
	}

	key := alertDedupeKey(event.DeviceID, actor, "browser", "", navigation.Domain)
	// Reuse an open browser alert even when its last network event is older.
	var existingID string
	err = tx.QueryRow(ctx, `
		SELECT id::text FROM alerts
		WHERE dedupe_key=$1 AND kind='browser_external_navigation' AND status <> 'closed'
		ORDER BY last_seen_at DESC LIMIT 1 FOR UPDATE`, key).Scan(&existingID)
	if err == nil {
		existing := Alert{
			ID: existingID, DedupeKey: key, Kind: "browser_external_navigation", Status: "open",
			DeviceID: event.DeviceID, Actor: actor, DestinationDomain: navigation.Domain,
			Evidence: make(map[string]any), FirstSeenAt: now, LastSeenAt: now,
		}
		applyBrowserNavigation(&existing, navigation, event, now)
		evidence, marshalErr := json.Marshal(existing.Evidence)
		if marshalErr != nil {
			return marshalErr
		}
		_, err = tx.Exec(ctx, `
			UPDATE alerts
			SET updated_at=$2, last_seen_at=$2, occurrence_count=occurrence_count+1,
			    message=$3, evidence=$4::jsonb
			WHERE id=$1::uuid`,
			existingID, now, existing.Message, evidence)
		return err
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	id, err := newUUID()
	if err != nil {
		return err
	}
	alert := newBrowserAlert(id, key, navigation, event, actor, now)
	evidence, err := json.Marshal(alert.Evidence)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO alerts(
			id, dedupe_key, kind, severity, status, title, message, device_id,
			actor, process, destination_ip, destination_domain, first_seen_at,
			last_seen_at, occurrence_count, last_event_id, created_at, updated_at,
			subject, resource, evidence
		) VALUES (
			$1::uuid, $2, $3, $4, 'open', $5, $6, $7::uuid,
			$8, $9, NULL, $10, $11, $11, 1, $12::uuid, $11, $11,
			'', '', $13::jsonb
		)`,
		alert.ID, alert.DedupeKey, alert.Kind, alert.Severity, alert.Title,
		alert.Message, alert.DeviceID, alert.Actor, alert.Process,
		alert.DestinationDomain, now, event.ID, evidence)
	return err
}
