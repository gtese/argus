package store

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

type RemoteListQuery struct {
	RemoteSummaryQuery
	Group, Sort, Account, Protocol, Target, File, Process, Session string
	MinBytes, MaxBytes                                             *int64
	Limit, Offset                                                  int
}

// Only return audit fields. In particular, command arguments and the full
// event payload are not needed to investigate a session.
type RemoteRow struct {
	Key       string    `json:"key"`
	Last      time.Time `json:"last_at"`
	Host      string    `json:"hostname"`
	Account   string    `json:"account"`
	Protocol  string    `json:"protocol"`
	Target    string    `json:"target"`
	Process   string    `json:"process"`
	Files     string    `json:"files"`
	Path      string    `json:"path"`
	FileCount int       `json:"file_count"`
	Events    int       `json:"events"`
	Sessions  int       `json:"sessions"`
	Measured  bool      `json:"measured"`
	Bytes     int64     `json:"bytes"`
}
type RemotePage struct {
	Total int         `json:"total"`
	Items []RemoteRow `json:"items"`
}

// Group rows carry aggregates only. Individual file paths belong to the
// event view and must not be attributed to an entire account or session.
func (p *RemotePage) project(group string) {
	for i := range p.Items {
		r := &p.Items[i]
		if group != "event" {
			r.Files, r.Path, r.Process = "", "", ""
		}
		if group == "account" || group == "protocol" {
			r.Host, r.Account, r.Protocol, r.Target = "", "", "", ""
		}
	}
}

func (s *Postgres) ListRemoteTransfers(ctx context.Context, q RemoteListQuery) (RemotePage, error) {
	page := RemotePage{Items: []RemoteRow{}}
	if !remoteRiskMatches(q.Risk) {
		return page, nil
	}
	where, args := remoteWhere(q.RemoteSummaryQuery)
	bind := func(v any) string { args = append(args, v); return fmt.Sprintf("$%d", len(args)) }
	filters := []string{"true"}
	for _, field := range []struct{ col, value string }{
		{"account", q.Account}, {"protocol", q.Protocol}, {"sid", q.Session},
	} {
		if field.value != "" {
			filters = append(filters, field.col+"="+bind(field.value))
		}
	}
	for _, field := range []struct{ col, value string }{
		{"target", q.Target}, {"process", q.Process}, {"files || ' ' || path", q.File},
	} {
		if field.value != "" {
			filters = append(filters, "strpos(lower("+field.col+"),lower("+bind(field.value)+"))>0")
		}
	}
	key := "sid"
	switch q.Group {
	case "account":
		key = "account"
		filters = append(filters, "account<>''")
	case "protocol":
		key = "protocol"
	case "event":
		key = "eid"
	}
	// Apply the volume range to matching session totals, never to individual
	// samples. Keep the event rows for subsequent evidence drill-down.
	source := "matched"
	bounds := []string{}
	if q.MinBytes != nil {
		bounds = append(bounds, "volume >= "+bind(*q.MinBytes)+"::bigint")
	}
	if q.MaxBytes != nil {
		bounds = append(bounds, "volume <= "+bind(*q.MaxBytes)+"::bigint")
	}
	if len(bounds) > 0 {
		source = "(SELECT *,sum(delta) OVER (PARTITION BY sid) AS volume FROM matched) sized WHERE " + strings.Join(bounds, " AND ")
	}
	order := "last_at DESC,key"
	if q.Sort == "bytes" {
		order = "bytes DESC," + order
	}
	limit, offset := bind(q.Limit), bind(q.Offset)
	// Only split the file metadata for the requested page. Filename counts
	// describe distinct observed names, not an inferred count of all files.
	sql := `WITH projected AS (
 SELECT event_id::text eid,collected_at,hostname,` + remoteSessionExpr + ` sid,
 coalesce(` + remoteAccountExpr + `,'') account,` + remoteProtocolExpr + ` protocol,
 ` + remoteDeltaExpr + ` delta,
 concat_ws(' · ',nullif(event_json->'attributes'->>'remote_computer',''),
 coalesce(nullif(event_json->'attributes'->>'remote_ip',''),event_json->'flow'->>'destination_ip')) target,
 coalesce(event_json->'attributes'->>'transfer_process','') process,
 coalesce(nullif(event_json->'attributes'->>'file_names',''),event_json->'attributes'->>'file_name','') files,
 coalesce(event_json->'attributes'->>'source_path','') path
 FROM events WHERE ` + where + `
 ), matched AS (SELECT * FROM projected WHERE ` + strings.Join(filters, " AND ") + `),
 filtered AS (SELECT *,` + key + ` AS key FROM ` + source + `),
 grouped AS (
 SELECT key,max(collected_at) last_at,count(*) events,count(distinct sid) sessions,coalesce(sum(delta),0)::bigint bytes,count(delta)>0 measured,
 min(hostname) hostname,min(account) account,min(protocol) protocol,max(target) target,max(process) process,
 max(files) files,max(path) path
 FROM filtered GROUP BY key
 ), paged AS (SELECT * FROM grouped ORDER BY ` + order + ` LIMIT ` + limit + ` OFFSET ` + offset + `),
 names AS (
 SELECT f.key,count(distinct name) file_count FROM filtered f JOIN paged p USING(key)
 CROSS JOIN LATERAL unnest(string_to_array(f.files,'|')) AS n(name)
 WHERE name<>'' GROUP BY f.key
 )
 SELECT (SELECT count(*) FROM grouped),coalesce(json_agg(result ORDER BY ` + order + `),'[]'::json)
 FROM (SELECT p.*,coalesce(n.file_count,0) file_count FROM paged p LEFT JOIN names n USING(key)) result`
	err := s.pool.QueryRow(ctx, sql, args...).Scan(&page.Total, &page.Items)
	page.project(q.Group)
	return page, err
}

func (m *MemoryStore) ListRemoteTransfers(_ context.Context, q RemoteListQuery) (RemotePage, error) {
	page := RemotePage{Items: []RemoteRow{}}
	if !remoteRiskMatches(q.Risk) {
		return page, nil
	}
	type sample struct {
		sid string
		row RemoteRow
	}
	var samples []sample
	volumes := map[string]int64{}
	search := strings.ToLower(strings.TrimSpace(q.Search))
	contains := func(value, part string) bool { return strings.Contains(strings.ToLower(value), strings.ToLower(part)) }
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, record := range m.events {
		e := record.Event
		if e.CollectedAt.Before(q.Since) || !matchesRemote(record, q.RemoteSummaryQuery, search) {
			continue
		}
		a := e.Attributes
		sid := firstNonEmptyValue(a["session_id"], e.ID)
		account, ip, exe := "", "", ""
		if e.Actor != nil {
			account = e.Actor.Username
		}
		if e.Flow != nil {
			ip = e.Flow.DestinationIP
		}
		if e.Process != nil {
			exe = e.Process.Executable
		}
		r := RemoteRow{Last: e.CollectedAt, Host: e.Host.Hostname, Account: strings.ToLower(strings.SplitN(firstNonEmptyValue(account, a["account"]), "@", 2)[0]),
			Protocol: strings.ToLower(firstNonEmptyValue(a["protocol"], exe)), Process: a["transfer_process"], Files: firstNonEmptyValue(a["file_names"], a["file_name"]), Path: a["source_path"],
			Target: firstNonEmptyValue(a["remote_ip"], ip)}
		if name := a["remote_computer"]; name != "" {
			if r.Target != "" {
				r.Target = " · " + r.Target
			}
			r.Target = name + r.Target
		}
		if (q.Account != "" && r.Account != q.Account) ||
			(q.Session != "" && sid != q.Session) || (q.Protocol != "" && r.Protocol != q.Protocol) ||
			!contains(r.Target, q.Target) || !contains(r.Process, q.Process) || !contains(r.Files+" "+r.Path, q.File) {
			continue
		}
		r.Key = sid
		switch q.Group {
		case "account":
			r.Key = r.Account
			if r.Key == "" {
				continue
			}
		case "protocol":
			r.Key = r.Protocol
		case "event":
			r.Key = e.ID
		}
		if delta, err := strconv.ParseInt(a["bytes_out_delta"], 10, 64); err == nil && delta >= 0 {
			r.Measured = true
			r.Bytes = delta
			volumes[sid] += delta
		}
		samples = append(samples, sample{sid, r})
	}
	type group struct {
		row        RemoteRow
		names, ids map[string]bool
	}
	groups := map[string]*group{}
	for _, s := range samples {
		total, measured := volumes[s.sid]
		if (q.MinBytes != nil && (!measured || total < *q.MinBytes)) || (q.MaxBytes != nil && (!measured || total > *q.MaxBytes)) {
			continue
		}
		r := s.row
		g := groups[r.Key]
		if g == nil {
			g = &group{r, map[string]bool{}, map[string]bool{}}
			g.row.Bytes = 0
			groups[r.Key] = g
		}
		if r.Last.After(g.row.Last) {
			g.row.Last = r.Last
		}
		g.row.Measured = g.row.Measured || r.Measured
		g.row.Events++
		g.row.Bytes += r.Bytes
		g.ids[s.sid] = true
		for _, name := range strings.Split(r.Files, "|") {
			if name != "" {
				g.names[name] = true
			}
		}
	}
	for _, g := range groups {
		g.row.Sessions = len(g.ids)
		g.row.FileCount = len(g.names)
		page.Items = append(page.Items, g.row)
	}
	sort.Slice(page.Items, func(i, j int) bool {
		a, b := page.Items[i], page.Items[j]
		if q.Sort == "bytes" && a.Bytes != b.Bytes {
			return a.Bytes > b.Bytes
		}
		if !a.Last.Equal(b.Last) {
			return a.Last.After(b.Last)
		}
		return a.Key < b.Key
	})
	page.project(q.Group)
	page.Total = len(page.Items)
	page.Items = page.Items[min(q.Offset, page.Total):min(q.Offset+q.Limit, page.Total)]
	return page, nil
}
