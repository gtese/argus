# Argus Phase 2: Behavior, Destination Policy, Alerts, and OIDC

> **For agentic workers:** REQUIRED SUB-SKILL: use superpowers:subagent-driven-development.

**Goal:** Turn the live pilot into a working monitor-only audit platform: collect login/process/network behavior, classify external destinations from a manually maintained allowlist, generate de-duplicated alerts, and permit normal administrators to sign in through Keycloak OIDC while keeping the local global admin.

**Spec:** `docs/superpowers/specs/2026-12-15-linux-security-management-platform-design.md`

## Global Constraints

- Monitor and audit only; never block traffic or modify host firewall, patches, sudoers, or accounts.
- Never read, traverse, write, or test `/eda/apps`, `/eda/workspace`, or `/nas_cifs/pdk/`.
- Never store passwords, tokens, private keys, raw payloads, or unredacted command arguments.
- Client CPU average <= 2%, RSS <= 256 MiB; all maps and queues are bounded.
- Whitelist rule: IP/CIDR OR observed domain match means internal; otherwise external.
- Alerts are in-platform only, de-duplicated, with evidence links and manual acknowledge/close.
- OIDC uses authorization code + PKCE S256 against `https://sso.tri.local/realms/tri`; `sec:admin` is the only admin role; local global admin remains.

## Task 1 — Server: whitelist, external classification, alerts, OIDC

Own `server/`, `contracts/` only where needed, migrations, server tests.

- Add `destination_rules` (IP/CIDR/domain), immutable alert records, and alert state transitions.
- `GET/POST/DELETE /api/v1/whitelist`; every mutation is Origin-protected and audited.
- Evaluate incoming `network.connect` events during ingestion: IP or domain match = internal; otherwise external. Create/update alerts grouped by device/account/process/destination in a five-minute window.
- `GET /api/v1/alerts`, `POST /api/v1/alerts/{id}/ack`, `POST /api/v1/alerts/{id}/close`.
- Add OIDC provider using discovery/JWKS, authorization code + PKCE S256, state/nonce validation, exact redirect URI, mapped `sec:admin`; retain local login. Add a keycloak client adapter with tests against a local mock OIDC server.
- Expose configured OIDC status/login URL without storing access/refresh tokens in browser storage.
- PostgreSQL integration tests cover alert dedupe and rule matching.

## Task 2 — Agent: session/process/network behavior

Own `agent/`.

- Add a bounded behavior collector that emits `session.start`, `session.end`, `auth.failure`, `sudo.exec`, `process.exec`, `process.exit`, and `network.connect` using `contracts/v1`.
- Use Linux eBPF tracepoints/kprobes where the Rocky 8 kernel permits; provide a read-only fallback from audit/journal and `/proc/net` that clearly marks degraded coverage rather than blocking.
- Observe `/proc` only for running process metadata and socket mapping; never open files in the EDA/NAS paths.
- Redact command arguments before event construction; bound argv length/count, map entries, ring buffers, and events per interval.
- Network events carry actual source/destination IP/ports, protocol, bytes/duration when available, observed domain evidence, and `via_proxy`.
- Add fixture and parser tests, failure/degradation tests, and static Rocky 8/amd64 build.

## Task 3 — Web: OIDC entry, rules, alert center

Own `web/`.

- Add OIDC login action when configured while preserving local admin login.
- Add whitelist page for IP/CIDR and domain rules with add/delete confirmation and audit reason.
- Add alert center with open/ack/closed filters, evidence drawer, acknowledge and close actions.
- Keep existing dashboard responsive and secure; no browser storage of credentials/tokens.
- Add real interaction tests and production build.

## Integration and deployment

Merge and review all branches, run Go/PostgreSQL/web checks, deploy to 110, restart Argus services, verify the existing enrolled host remains online, and create a synthetic outbound network event that triggers and clears an alert in the UI.
