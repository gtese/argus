# Security Alert Center Redesign

**Goal:** Turn Alert Center from a chronological alert feed into a security operations view with categories, severity/status/asset/time/search filters, aggregate counts, and rich transfer evidence.

## Categories

- `egress`: external_destination, browser_external_navigation
- `remote_session`: remote_session_egress
- `content`: content_match and content-* kinds
- `account`: sudo/root/account/privilege changes
- `host_config`: firewall/listening/configuration changes
- `client`: offline, certificate, queue/spool, IP mismatch, client health/degradation
- `operations`: credentials, scans, deployments, archives, backups, releases
- `other`: future kinds

## Server API

Extend `GET /api/v1/alerts` with server-side filters:

- `status=open|acknowledged|closed|all`
- `category`, `severity`, `device_id`, `from`, `to`, `q`
- `limit` and opaque stable cursor

Each alert includes derived `category`. Response includes `alerts`, `has_more`, `next_cursor`, and aggregate facets for total/documented categories, severities, statuses and affected devices for the selected non-status filters. Search covers destination IP/domain/URL, account, program, protocol, message/title; no secret evidence is searched.

PostgreSQL and memory store behavior must match; invalid filters return 400. Existing status-only clients remain compatible.

## Web UI

Replace flat table with a security center:

- top summary cards: open critical/high, open total, affected devices, recent high-risk;
- category tabs with counts;
- filters for status, severity, device, time window and text search;
- server-paginated results grouped/ordered by severity then last seen, with category tags and concise evidence: target IP/domain, port, protocol, program, account, URL/session;
- side evidence drawer preserving full alert context and acknowledge/close actions;
- responsive and keyboard accessible; no raw secrets or page content rendered.

## Tests

- category mapping and filter combinations in PostgreSQL/memory/API;
- cursor stability, pagination, facet counts and invalid input;
- frontend category/severity/status/device/search interactions and ensure acknowledged/closed alerts stay visible according to filters.
