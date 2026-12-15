# Argus Phase 3: Content DLP, Fingerprints, Alerts, and Retention

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development.

**Goal:** Add real plaintext inspection only after a supported process enters an outbound transfer path, produce privacy-safe content findings without storing bodies, retain only digests for fingerprints, and implement 30-day online / 180-day signed archive retention.

**Spec:** `docs/superpowers/specs/2026-12-15-linux-security-management-platform-design.md`

## Global Constraints

- Inspect plaintext only in memory on the outbound path; never persist content, snippets containing secrets, or raw network payloads.
- Never open, traverse, modify, or test `/eda/apps`, `/eda/workspace`, or `/nas_cifs/pdk/`.
- Never decrypt TLS or install a TLS trust root.
- Built-in rules cover credentials, API keys, tokens, private keys, source-code indicators, and approved chip R&D indicators.
- Fingerprint imports contain only keyed, non-reversible chunk digests; no plaintext is uploaded.
- Alerts include rule ID, content class, masked hash, process/account/flow evidence, and no secret text.
- Client resource bounds remain CPU <= 2% average, RSS <= 256 MiB, queue <= 2 GiB.
- Online events remain searchable for 30 days; encrypted, signed archives remain through day 180.

## Task 1 — Agent content engine and supported outbound capture

Own `agent/`.

- Add a bounded streaming content scanner: secret/API key/private-key/token rules, source-code indicators, chip R&D text indicators, and keyed content-defined chunk fingerprints (HMAC-SHA-256 with a fingerprint key).
- Add safe capture adapters using Linux eBPF uprobes at plaintext boundaries for supported dynamically linked tools (OpenSSL/libSSL `SSL_write` and, where reliably identifiable, libcrypto plaintext before encryption). Copy only bounded chunks through perf buffers, scan immediately, zeroize userspace buffers, and emit only minimal `content.match` evidence.
- Never attach probes unless they load and the application is in the supported executable set; mark `content_visibility=unsupported/unknown/deferred` when no safe plaintext path exists.
- Record tool, process, uid/euid, flow/domain evidence, rule IDs, content class, match count, and masked digest. Do not store plaintext in logs, events, queue, or tests.
- Support signed fingerprint-bundle import with version/key ID; a keyed digest must not permit plaintext recovery.
- Add deterministic scanner, chunk-boundary, fingerprint, redaction, bounded-memory, zeroization, degraded-mode, and tool-capture tests. Test against synthetic curl/Python HTTPS uploads in the isolated fixture server; do not decrypt TLS.

## Task 2 — Server content alerts, fingerprints, retention, and archives

Own `server/` and migrations; do not conflict with agent directories.

- Accept `content.match` events, validate evidence contains no raw body/secret, and create de-duplicated content alerts with severity by content class.
- Add versioned fingerprint bundle storage/import API (digest-only) and distribution metadata for agents.
- Add archive worker: roll completed daily PostgreSQL events into AES-256-GCM encrypted, zstd-compressed, hash-chained/signed archive segments; verify readback and counts before removing online rows after 30 days; keep archives through 180 days.
- Enforce deletion, export, integrity verification, and purge audit. Foreign keys to events must use safe delete behavior.
- Add configurable paths, schedules, dry-run report, tamper/length mismatch detection, and tests using PostgreSQL 16 fixtures. No test touches production or EDA/NAS paths.
- Expose archive status and verification endpoints to administrators.

## Task 3 — Web content evidence, fingerprints, retention status

Own `web/`.

- Add a content findings area/filter in Access Audit and content alerts in Alert Center with masked evidence only.
- Add fingerprint bundle import/status screen with file digest and version/key ID; never expose content.
- Add retention/archive health panel showing online range, archive range, segment verification, last rollover, and failures.
- Add tests for safe rendering (no raw content snippets), filters, import errors, and retention status. Production build and audit must pass.

## Integration

Review and merge all branches, run Go/PostgreSQL/web tests, install on 110, upload a synthetic secret-bearing file to an allowed external fixture only through a supported tool, verify one content alert with masked evidence and confirm no plaintext in PostgreSQL, spool, archives, logs, exports, or web storage.
