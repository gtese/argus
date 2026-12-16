# Quiet Periodic Inventory and Process Whitelist

**Goal:** Continue collecting periodic inventory without generating audit noise when nothing changed, keep heartbeat internal to device telemetry, and suppress system-process external alerts through a safe managed whitelist.

## Quiet inventory and heartbeat

- Agent still collects sudo, firewall, patch, mounts and listener state every interval.
- Persist a canonical digest per inventory module in root-only agent state. Emit the inventory event only on first observation or digest change; restarts must not re-emit unchanged baselines.
- Client heartbeat remains necessary for online/certificate/queue monitoring. It is transport/device telemetry: server validates and records signatures/sequence/last-seen/status but does not insert heartbeat into searchable audit `events` or return it in recent events.
- No changed digest: no inventory event upload. Changed state: emit normal event and existing rule evaluation applies.

## Process whitelist

- Managed server-side list of exact canonical executable paths, with label, reason, enabled state and audit metadata.
- Default seed: `/usr/sbin/chronyd` for low-risk external network alert suppression.
- Whitelist only suppresses `external_destination` alerts for matching process evidence. It never suppresses content hits, remote-session egress, credential/sudo changes or other alerts.
- Match exact canonical path only; no basename, wildcard, substring or empty executable. An unprivileged user cannot masquerade as `/usr/sbin/chronyd` without root write access to that path.
- APIs: `GET/POST/DELETE /api/v1/process-whitelist`; delete requires reason. Admin UI supports viewing/adding/removing entries.
- White-listed network events remain stored/searchable; suppression is applied only to alert generation and is visible in rule evaluation metadata.

## Tests

- Agent digest persistence/restart/change behavior for each inventory kind and heartbeat preservation.
- Server heartbeat non-persistence, device online updates, signed batch idempotency.
- Whitelist exact matching, chronyd default seed, suppression scope, invalid path rejection, add/delete audit, memory/Postgres consistency.
- Frontend whitelist management and confirmation.
