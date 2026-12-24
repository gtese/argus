package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func remoteActivityBuckets(query RemoteSummaryQuery) []RemoteActivityBucket {
	until := query.Until
	if until.IsZero() {
		until = time.Now().UTC()
	}
	start := until.UTC().Add(-24 * time.Hour)
	if !query.Since.IsZero() {
		duration := until.Sub(query.Since)
		if duration >= 23*time.Hour && duration <= 24*time.Hour+time.Minute {
			start = query.Since.UTC()
		}
	}
	buckets := make([]RemoteActivityBucket, 24)
	for index := range buckets {
		buckets[index].At = start.Add(time.Duration(index) * time.Hour)
	}
	return buckets
}

func remoteRiskMatches(risk string) bool {
	risk = strings.ToLower(strings.TrimSpace(risk))
	return risk == "" || risk == "all" || risk == "high"
}

func emptyRemoteSummary(query RemoteSummaryQuery) RemoteTransferSummary {
	until := query.Until
	if until.IsZero() {
		until = time.Now().UTC()
	}
	return RemoteTransferSummary{
		GeneratedAt: until, Activity: remoteActivityBuckets(query),
	}
}

func (s *Postgres) SummarizeRemoteTransfers(ctx context.Context, query RemoteSummaryQuery) (RemoteTransferSummary, error) {
	until := query.Until
	if until.IsZero() {
		until = time.Now().UTC()
	}
	summary := emptyRemoteSummary(query)
	if !remoteRiskMatches(query.Risk) {
		return summary, nil
	}
	buildWhere := func(includeSince bool, activity bool) (string, []any) {
		args := []any{string(v1.EventKindRemoteEgress)}
		clauses := []string{`kind=$1`, `internal_only=false`, `NOT (
			(event_json->'attributes'->>'transfer_process'='rsync'
			 AND coalesce(event_json->'attributes'->>'transfer_args','') <> ''
			 AND coalesce(event_json->'attributes'->>'transfer_args','') NOT LIKE '%"--sender"%')
			OR (event_json->'attributes'->>'transfer_process'='tar'
			 AND (coalesce(event_json->'attributes'->>'transfer_args','') LIKE '%xzf","%'
			      OR coalesce(event_json->'attributes'->>'transfer_args','') LIKE '%xf","%'))
			OR (event_json->'attributes'->>'transfer_process' IN ('scp','scp-server')
			 AND coalesce(event_json->'attributes'->>'transfer_args','') LIKE '%"-t"%')
		)`}
		if includeSince && !query.Since.IsZero() {
			args = append(args, query.Since)
			clauses = append(clauses, fmt.Sprintf(`collected_at >= $%d`, len(args)))
		}
		if activity {
			args = append(args, summary.Activity[0].At)
			clauses = append(clauses, fmt.Sprintf(`collected_at >= $%d`, len(args)))
		}
		if query.DeviceID != "" {
			args = append(args, query.DeviceID)
			clauses = append(clauses, fmt.Sprintf(`device_id=$%d::uuid`, len(args)))
		}
		if search := strings.TrimSpace(query.Search); search != "" {
			args = append(args, search)
			clauses = append(clauses, fmt.Sprintf(
				`strpos(lower(hostname || ' ' || event_json::text), lower($%d)) > 0`, len(args)))
		}
		return strings.Join(clauses, " AND "), args
	}

	where, args := buildWhere(true, false)
	accountExpr := `lower(split_part(coalesce(nullif(event_json->'actor'->>'username',''), nullif(event_json->'attributes'->>'account','')),'@',1))`
	sessionExpr := `coalesce(nullif(event_json->'attributes'->>'session_id',''), event_id::text)`
	protocolExpr := `coalesce(nullif(lower(event_json->'attributes'->>'protocol'),''), nullif(lower(event_json->'process'->>'executable'),''), '')`
	row := s.pool.QueryRow(ctx, `
		SELECT count(*)::bigint,
		       count(DISTINCT `+sessionExpr+`)::bigint,
		       coalesce(sum(CASE
		         WHEN (event_json->'attributes'->>'bytes_out_delta') ~ '^[0-9]+$'
		         THEN (event_json->'attributes'->>'bytes_out_delta')::bigint ELSE 0 END), 0)::bigint,
		       count(DISTINCT `+accountExpr+`) FILTER (WHERE `+accountExpr+` <> '')::bigint,
		       count(DISTINCT `+sessionExpr+`) FILTER (WHERE `+protocolExpr+`='ssh')::bigint,
		       count(DISTINCT `+sessionExpr+`) FILTER (WHERE `+protocolExpr+`='rdp')::bigint
		FROM events WHERE `+where, args...)
	if err := row.Scan(&summary.RawEvents, &summary.Sessions, &summary.BytesOutDelta,
		&summary.Accounts, &summary.SSHSessions, &summary.RDPSessions); err != nil {
		return RemoteTransferSummary{}, err
	}

	where, args = buildWhere(false, true)
	rows, err := s.pool.Query(ctx, `
		SELECT floor(extract(epoch FROM (collected_at - $`+fmt.Sprint(len(args))+`::timestamptz))/3600)::bigint AS bucket,
		       count(*)::bigint
		FROM events WHERE `+where+`
		GROUP BY 1 ORDER BY 1`, args...)
	if err != nil {
		return RemoteTransferSummary{}, err
	}
	defer rows.Close()
	counts := make(map[int64]int64, 24)
	for rows.Next() {
		var bucket int64
		var count int64
		if err := rows.Scan(&bucket, &count); err != nil {
			return RemoteTransferSummary{}, err
		}
		if bucket >= 0 && bucket < 24 {
			counts[bucket] = count
		}
	}
	if err := rows.Err(); err != nil {
		return RemoteTransferSummary{}, err
	}
	for index := range summary.Activity {
		summary.Activity[index].Count = counts[int64(index)]
	}
	return summary, nil
}

func (m *MemoryStore) SummarizeRemoteTransfers(_ context.Context, query RemoteSummaryQuery) (RemoteTransferSummary, error) {
	sum := emptyRemoteSummary(query)
	if !remoteRiskMatches(query.Risk) {
		return sum, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	search := strings.ToLower(strings.TrimSpace(query.Search))
	sessions := make(map[string]struct{})
	sshSessions := make(map[string]struct{})
	rdpSessions := make(map[string]struct{})
	accounts := make(map[string]struct{})
	activityStart := sum.Activity[0].At
	counts := make(map[int64]int64, 24)
	for _, record := range m.events {
		event := record.Event
		if event.Kind != v1.EventKindRemoteEgress || record.Internal {
			continue
		}
		if v1.EventRemoteTransferDirection(event.Attributes) == v1.TransferDirectionInbound {
			continue
		}
		if query.DeviceID != "" && event.DeviceID != query.DeviceID {
			continue
		}
		if search != "" {
			rawEvent, _ := json.Marshal(event)
			encoded := event.Host.Hostname + " " + string(rawEvent)
			if !strings.Contains(strings.ToLower(encoded), search) {
				continue
			}
		}
		sessionID := strings.TrimSpace(event.Attributes["session_id"])
		if sessionID == "" {
			sessionID = event.ID
		}
		protocol := strings.ToLower(strings.TrimSpace(event.Attributes["protocol"]))
		if !event.CollectedAt.Before(activityStart) && !event.CollectedAt.After(sum.GeneratedAt) {
			index := int64(event.CollectedAt.Sub(activityStart) / time.Hour)
			if index >= 0 && index < 24 {
				counts[index]++
			}
		}
		if !query.Since.IsZero() && event.CollectedAt.Before(query.Since) {
			continue
		}
		sum.RawEvents++
		sessions[sessionID] = struct{}{}
		if protocol == "ssh" {
			sshSessions[sessionID] = struct{}{}
		}
		if protocol == "rdp" {
			rdpSessions[sessionID] = struct{}{}
		}
		actor := ""
		if event.Actor != nil {
			actor = event.Actor.Username
		}
		account := strings.ToLower(strings.SplitN(firstNonEmptyValue(event.Attributes["account"], actor), "@", 2)[0])
		if account != "" {
			accounts[account] = struct{}{}
		}
		if value, err := strconv.ParseInt(event.Attributes["bytes_out_delta"], 10, 64); err == nil && value > 0 {
			sum.BytesOutDelta += value
		}
	}
	sum.Sessions = int64(len(sessions))
	sum.Accounts = int64(len(accounts))
	sum.SSHSessions = int64(len(sshSessions))
	sum.RDPSessions = int64(len(rdpSessions))
	for index := range sum.Activity {
		sum.Activity[index].Count = counts[int64(index)]
	}
	return sum, nil
}

func firstNonEmptyValue(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
