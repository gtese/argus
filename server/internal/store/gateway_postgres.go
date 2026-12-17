package store

import (
	"context"
	"errors"
	"strings"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func nullableBigint(value *uint64) *int64 {
	if value == nil {
		return nil
	}
	converted := int64(*value)
	return &converted
}

func (s *Postgres) AcceptGatewayBatch(ctx context.Context, gatewayID string, batch v1.GatewayBatch, receivedAt time.Time) (AcceptResult, error) {
	normalized, err := normalizeGatewayBatch(batch, gatewayID)
	if err != nil {
		return AcceptResult{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return AcceptResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var role string
	err = tx.QueryRow(ctx, `SELECT role FROM devices WHERE id=$1::uuid FOR UPDATE`, gatewayID).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return AcceptResult{}, ErrNotFound
	}
	if err != nil {
		return AcceptResult{}, err
	}
	if role != DeviceRoleGateway {
		return AcceptResult{}, ErrInvalidRole
	}

	var existingGateway, existingHash string
	err = tx.QueryRow(ctx, `
		SELECT gateway_id::text, batch_hash FROM gateway_batches WHERE batch_id=$1`, batch.BatchID).
		Scan(&existingGateway, &existingHash)
	if err == nil {
		if existingGateway != gatewayID || existingHash != batch.BatchHash {
			return AcceptResult{}, ErrBatchConflict
		}
		if _, err := tx.Exec(ctx, `
			UPDATE devices SET last_seen_at=$2 WHERE id=$1::uuid`, gatewayID, receivedAt); err != nil {
			return AcceptResult{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return AcceptResult{}, err
		}
		return AcceptResult{Replayed: true}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return AcceptResult{}, err
	}

	var previous string
	if err := tx.QueryRow(ctx, `
		SELECT last_hash FROM gateway_chain_state WHERE gateway_id=$1::uuid FOR UPDATE`,
		gatewayID).Scan(&previous); err != nil {
		return AcceptResult{}, err
	}
	if normalized.PrevChainHash != previous {
		return AcceptResult{}, ErrChainMismatch
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO gateway_batches(batch_id, gateway_id, batch_hash, prev_chain_hash,
		                            signature, received_at, summary_count)
		VALUES ($1, $2::uuid, $3, $4, $5, $6, $7)`,
		batch.BatchID, gatewayID, batch.BatchHash, batch.PrevChainHash,
		batch.Signature, receivedAt, len(normalized.Summaries)); err != nil {
		return AcceptResult{}, err
	}

	type sourceCandidate struct {
		id       string
		hostname string
	}
	sourcesByIP := make(map[string][]sourceCandidate)
	sourceRows, err := tx.Query(ctx, `
		SELECT id::text, hostname, host(ip) FROM devices WHERE role='agent'`)
	if err != nil {
		return AcceptResult{}, err
	}
	for sourceRows.Next() {
		var source sourceCandidate
		var sourceIP string
		if err := sourceRows.Scan(&source.id, &source.hostname, &sourceIP); err != nil {
			sourceRows.Close()
			return AcceptResult{}, err
		}
		sourcesByIP[sourceIP] = append(sourcesByIP[sourceIP], source)
	}
	if err := sourceRows.Err(); err != nil {
		sourceRows.Close()
		return AcceptResult{}, err
	}
	sourceRows.Close()

	for _, summary := range normalized.Summaries {
		matches := sourcesByIP[summary.SourceIP]
		sourceDeviceID, sourceHostname := "", ""
		correlation := GatewayCorrelationUnmatched
		if len(matches) == 1 {
			sourceDeviceID, sourceHostname = matches[0].id, matches[0].hostname
			correlation = GatewayCorrelationMatched
		} else if len(matches) > 1 {
			correlation = GatewayCorrelationAmbiguous
		}
		domain := any(nil)
		if summary.DestinationDomain != "" {
			domain = summary.DestinationDomain
		}
		destinationIP := any(nil)
		if summary.DestinationIP != "" {
			destinationIP = summary.DestinationIP
		}
		sourcePort := any(nil)
		if summary.SourcePort != 0 {
			sourcePort = int(summary.SourcePort)
		}
		deviceID := any(nil)
		if sourceDeviceID != "" {
			deviceID = sourceDeviceID
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO gateway_summaries(
				summary_id, gateway_id, batch_id, collected_at, received_at,
				source_ip, source_port, destination_ip, destination_domain,
				destination_port, protocol, action, policy_label, duration_ms,
				response_bytes, source_device_id, source_hostname, correlation_state,
				content_visibility)
			VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6::inet, $7, $8::inet, $9,
			        $10, $11, $12, $13, $14, $15, $16::uuid, $17, $18, $19)`,
			summary.ID, gatewayID, batch.BatchID, summary.CollectedAt, receivedAt,
			summary.SourceIP, sourcePort, destinationIP, domain,
			int(summary.DestinationPort), summary.Protocol, summary.Action,
			summary.PolicyLabel, nullableBigint(summary.DurationMillis),
			nullableBigint(summary.ResponseBytes), deviceID, sourceHostname,
			correlation, GatewayContentVisibilityUnknown)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return AcceptResult{}, ErrBatchConflict
			}
			return AcceptResult{}, err
		}
	}
	if _, err := tx.Exec(ctx, `
		UPDATE gateway_chain_state SET last_hash=$2 WHERE gateway_id=$1::uuid`,
		gatewayID, batch.BatchHash); err != nil {
		return AcceptResult{}, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE devices SET last_seen_at=$2 WHERE id=$1::uuid`, gatewayID, receivedAt); err != nil {
		return AcceptResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return AcceptResult{}, err
	}
	return AcceptResult{Inserted: len(normalized.Summaries)}, nil
}

func (s *Postgres) TouchGateway(ctx context.Context, gatewayID string, at time.Time) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE devices SET last_seen_at=$2 WHERE id=$1::uuid AND role='gateway'`,
		gatewayID, at)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Postgres) ListGatewaySummaries(ctx context.Context, query GatewaySummaryQuery) ([]GatewaySummaryRecord, error) {
	limit := query.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT s.summary_id::text, s.collected_at, host(s.source_ip),
		       COALESCE(s.source_port, 0), COALESCE(host(s.destination_ip), ''),
		       COALESCE(s.destination_domain, ''), s.destination_port, s.protocol,
		       s.action, s.policy_label,
		       COALESCE(s.duration_ms, -1), COALESCE(s.response_bytes, -1),
		       s.gateway_id::text, g.hostname, s.received_at,
		       COALESCE(s.source_device_id::text, ''), s.source_hostname,
		       s.correlation_state, s.content_visibility
		FROM gateway_summaries s
		JOIN devices g ON g.id=s.gateway_id
		WHERE ($1='' OR s.source_device_id=$1::uuid)
		  AND ($2='' OR s.correlation_state=$2)
		  AND ($3='' OR s.action=$3)
		  AND ($4='' OR s.destination_domain=$4)
		ORDER BY s.collected_at DESC, s.summary_id DESC
		LIMIT $5`,
		query.SourceDeviceID, query.CorrelationState, query.Action,
		strings.ToLower(strings.TrimSpace(query.Domain)), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]GatewaySummaryRecord, 0, limit)
	for rows.Next() {
		var item GatewaySummaryRecord
		var sourcePort, destinationPort int
		var duration, response int64
		if err := rows.Scan(
			&item.ID, &item.CollectedAt, &item.SourceIP, &sourcePort, &item.DestinationIP,
			&item.DestinationDomain, &destinationPort, &item.Protocol, &item.Action,
			&item.PolicyLabel, &duration, &response, &item.GatewayID, &item.GatewayHostname,
			&item.ReceivedAt, &item.SourceDeviceID, &item.SourceHostname,
			&item.CorrelationState, &item.ContentVisibility,
		); err != nil {
			return nil, err
		}
		item.SourcePort = uint16(sourcePort)
		item.DestinationPort = uint16(destinationPort)
		if duration >= 0 {
			value := uint64(duration)
			item.DurationMillis = &value
		}
		if response >= 0 {
			value := uint64(response)
			item.ResponseBytes = &value
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Postgres) GatewayCoverage(ctx context.Context, now time.Time, offlineAfter time.Duration) (GatewayCoverage, error) {
	out := GatewayCoverage{
		GeneratedAt: now.UTC(), WindowHours: 24,
		OfflineAfterSeconds: int64(offlineAfter.Seconds()),
		Gateways:            make([]GatewayCoverageGateway, 0),
	}
	deviceRows, err := s.pool.Query(ctx, `
		SELECT id::text, hostname, host(ip), role, agent_version, enrolled_at, last_seen_at
		FROM devices WHERE role='gateway' ORDER BY hostname, enrolled_at`)
	if err != nil {
		return out, err
	}
	for deviceRows.Next() {
		var device GatewayCoverageGateway
		if err := deviceRows.Scan(&device.ID, &device.Hostname, &device.IP, &device.Role,
			&device.AgentVersion, &device.EnrolledAt, &device.LastSeenAt); err != nil {
			deviceRows.Close()
			return out, err
		}
		device.Online = device.LastSeenAt != nil && now.Sub(*device.LastSeenAt) <= offlineAfter
		out.Gateways = append(out.Gateways, device)
	}
	if err := deviceRows.Err(); err != nil {
		deviceRows.Close()
		return out, err
	}
	deviceRows.Close()

	rows, err := s.pool.Query(ctx, `
		SELECT gateway_id::text, count(*),
		       count(*) FILTER (WHERE action='allowed'),
		       count(*) FILTER (WHERE action='blocked'),
		       count(*) FILTER (WHERE correlation_state='matched'),
		       count(*) FILTER (WHERE correlation_state='unmatched'),
		       count(*) FILTER (WHERE correlation_state='ambiguous'),
		       count(*) FILTER (WHERE content_visibility='unknown'),
		       max(collected_at)
		FROM gateway_summaries
		WHERE collected_at >= $1 AND collected_at <= $2
		GROUP BY gateway_id`, now.Add(-24*time.Hour), now.Add(5*time.Minute))
	if err != nil {
		return out, err
	}
	defer rows.Close()
	countsByGateway := make(map[string]GatewayCoverageCounts)
	lastByGateway := make(map[string]time.Time)
	for rows.Next() {
		var gatewayID string
		var counts GatewayCoverageCounts
		var last time.Time
		if err := rows.Scan(&gatewayID, &counts.Summaries, &counts.Allowed, &counts.Blocked,
			&counts.Matched, &counts.Unmatched, &counts.Ambiguous, &counts.ContentUnknown, &last); err != nil {
			return out, err
		}
		countsByGateway[gatewayID] = counts
		lastByGateway[gatewayID] = last
		out.Totals.Summaries += counts.Summaries
		out.Totals.Allowed += counts.Allowed
		out.Totals.Blocked += counts.Blocked
		out.Totals.Matched += counts.Matched
		out.Totals.Unmatched += counts.Unmatched
		out.Totals.Ambiguous += counts.Ambiguous
		out.Totals.ContentUnknown += counts.ContentUnknown
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	for index := range out.Gateways {
		gateway := &out.Gateways[index]
		gateway.Counts = countsByGateway[gateway.ID]
		if last, ok := lastByGateway[gateway.ID]; ok {
			gateway.LastSummaryAt = &last
		}
	}
	return out, nil
}
