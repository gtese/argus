# Argus Phase 7: Encrypted Offline Spool and Complete Alert Rules

**Goal:** Make the monitoring path durable across platform outages and complete the approved alert-rule baseline beyond external/content destination alerts.

**Spec:** `docs/superpowers/specs/2026-12-15-linux-security-management-platform-design.md`

## Task 1 — Agent encrypted bounded spool

Own `agent/`. Replace the single pending-batch file with an encrypted durable event spool:

- authenticated AES-256-GCM encrypted queue at rest with per-device random key stored root-only, protected against symlink/arbitrary file access;
- default 2 GiB hard cap, at least 72-hour retention when size permits;
- priority preservation: authentication/sudo/security summaries/content hits before low-priority process/network details; evict oldest low-priority entries and record exact dropped time/count/priority;
- pending batch replay and event IDs remain idempotent; fsync files/directories; crash recovery and corrupt entry quarantine without blocking collection;
- spill/segment rotation bounded per file; never persist plaintext bodies or real EDA/NAS data;
- tests for encrypted-at-rest (no clear event text), 72h simulation, cap/eviction priority, crash recovery, corrupt segment, replay/dedupe, and no blocking.

## Task 2 — Server alert rule engine

Own `server/` and migrations. Add deduplicated alerts for:

- new root-equivalent/sudo account, sudoers/group/account state change (inventory diff);
- firewall rule change and new non-loopback listening port (inventory diff);
- client offline beyond threshold, certificate expiry within 30 days, local queue >=80% or dropped events;
- asset registered IP mismatch, administrative credential use failure/revocation;
- scan/deployment/archive/backup job failures (where backend reports);
keep patch status display-only by default.

Implement background evaluation with durable alert state, ack/close evidence, tests for threshold boundaries/dedupe/recovery, and no dependency on external SIEM. Do not alter host state.

## Integration

Run Go/PostgreSQL tests, deploy, restart agents, confirm both hosts remain online, verify encrypted spool files contain no clear event text, simulate priority overflow and offline alerts, and close synthetic alerts after evidence capture.
