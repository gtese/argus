package store

import (
	"fmt"
	"strings"
)

const alertCategorySQL = `CASE
	WHEN lower(kind) IN ('external_destination','browser_external_navigation') THEN 'egress'
	WHEN lower(kind) = 'remote_session_egress' THEN 'remote_session'
	WHEN lower(kind) = 'content_match' OR lower(kind) LIKE 'content_%' THEN 'content'
	WHEN lower(kind) LIKE '%sudo%' OR lower(kind) LIKE '%root_%' OR lower(kind) LIKE '%account%' OR lower(kind) LIKE '%privilege%' THEN 'account'
	WHEN lower(kind) LIKE '%firewall%' OR lower(kind) LIKE '%listening%' OR lower(kind) LIKE '%host_config%' THEN 'host_config'
	WHEN lower(kind) LIKE '%client%' OR lower(kind) LIKE '%certificate%' OR lower(kind) LIKE '%queue%' OR lower(kind) LIKE '%spool%' OR lower(kind) LIKE '%asset_ip%' THEN 'client'
	WHEN lower(kind) LIKE '%credential%' OR lower(kind) LIKE '%deployment%' OR lower(kind) LIKE '%scan%' OR lower(kind) LIKE '%archive%' OR lower(kind) LIKE '%backup%' OR lower(kind) LIKE '%release%' THEN 'operations'
	ELSE 'other' END`

const alertSeverityRankSQL = `CASE lower(severity)
	WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2
	WHEN 'low' THEN 1 ELSE 0 END`

type alertSQLBuilder struct {
	args []any
}

func (b *alertSQLBuilder) add(value any) string {
	b.args = append(b.args, value)
	return fmt.Sprintf("$%d", len(b.args))
}

func (b *alertSQLBuilder) alertFilters(query AlertQuery, includeStatus bool) string {
	clauses := make([]string, 0, 8)
	if includeStatus && query.Status != "" && query.Status != "all" {
		clauses = append(clauses, "a.status="+b.add(query.Status))
	}
	if query.Category != "" && query.Category != "all" {
		clauses = append(clauses, alertCategorySQL+"="+b.add(query.Category))
	}
	if query.Severity != "" && query.Severity != "all" {
		clauses = append(clauses, "lower(a.severity)="+b.add(query.Severity))
	}
	if query.DeviceID != "" {
		clauses = append(clauses, "a.device_id="+b.add(query.DeviceID)+"::uuid")
	}
	if query.From != nil {
		clauses = append(clauses, "a.last_seen_at>="+b.add(*query.From))
	}
	if query.To != nil {
		clauses = append(clauses, "a.last_seen_at<="+b.add(*query.To))
	}
	if search := strings.TrimSpace(query.Search); search != "" {
		placeholder := b.add(search)
		searchable := []string{
			"a.title", "a.message", "a.actor", "a.process", "a.subject", "a.resource",
			"a.destination_domain", "coalesce(host(a.destination_ip),'')",
			"coalesce(a.evidence->>'url','')", "coalesce(a.evidence->>'program_name','')",
			"coalesce(a.evidence->>'browser','')", "coalesce(a.evidence->>'protocol','')",
			"coalesce(a.evidence->>'session_id','')",
			"coalesce(a.evidence->>'file_name','')", "coalesce(a.evidence->>'source_path','')",
			"coalesce(a.evidence->>'file_names','')",
			"coalesce(a.evidence->>'remote_computer','')", "coalesce(a.evidence->>'transfer_process','')",
		}
		parts := make([]string, 0, len(searchable))
		for _, column := range searchable {
			parts = append(parts, "strpos(lower(coalesce("+column+",'')), lower("+placeholder+"))>0")
		}
		clauses = append(clauses, "("+strings.Join(parts, " OR ")+")")
	}
	return strings.Join(clauses, " AND ")
}

func joinAlertWhere(clauses []string) string {
	if len(clauses) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(clauses, " AND ")
}

func alertCursorClause(builder *alertSQLBuilder, cursor *alertCursor) string {
	if cursor == nil {
		return ""
	}
	rank := builder.add(cursor.Rank)
	seen := builder.add(cursor.LastSeen)
	id := builder.add(cursor.ID) + "::uuid"
	return fmt.Sprintf(
		"(%s<%s OR (%s=%s AND (a.last_seen_at,a.id)<(%s,%s)))",
		alertSeverityRankSQL, rank, alertSeverityRankSQL, rank, seen, id,
	)
}

func facetCandidateQuery(query AlertQuery) (string, []any) {
	builder := &alertSQLBuilder{}
	candidate := AlertQuery{From: query.From, To: query.To, Search: query.Search}
	where := builder.alertFilters(candidate, false)
	sql := `SELECT a.kind, a.severity, a.status, COALESCE(a.device_id::text,'') FROM alerts a`
	if where != "" {
		sql += " WHERE " + where
	}
	return sql, builder.args
}
