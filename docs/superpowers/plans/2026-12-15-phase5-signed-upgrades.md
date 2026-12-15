# Argus Phase 5: Signed Autonomous Client Upgrades

**Goal:** Allow enrolled Rocky hosts to pull new agent releases over mTLS, verify Ed25519 manifest signatures and artifact hashes locally, update atomically, and roll back when health activation fails.

**Spec:** `docs/superpowers/specs/2026-12-15-linux-security-management-platform-design.md`

## Security Constraints

- Agent release signing private key never enters the control node or agent; control node has only the public key and signed manifest.
- Agents trust only configured Ed25519 public key and platform mTLS identity.
- Verify manifest signature, version monotonicity, artifact names, sizes and SHA-256 hashes before writing privileged paths.
- Download to root-owned temporary directory, reject symlinks/non-regular files, fsync, keep previous binary/unit, atomically replace, restart service, and mark successful only after new version heartbeat.
- If activation fails, restore prior binary/unit within a bounded activation window and restart it.
- Never downgrade unless an explicitly signed rollback manifest is configured and audited.
- No secrets/body/payload persisted; no access to real EDA/NAS paths.

## Task 1 — Control-plane release distribution

Own `server/`. Extend existing release manifest loader:

- mTLS agent endpoints `GET /agent/v1/releases/current` and `GET /agent/v1/releases/{version}/artifacts/{name}`;
- request identity must be an enrolled device with valid mTLS headers;
- manifest/signature bytes served unchanged; artifacts streamed from the validated release directory with bounded names and no path traversal;
- telemetry/heartbeat records agent reported version, update state, last error, previous version and rollback count;
- admin API `GET /api/v1/releases/status` summarizes deployed/current/previous/failed versions;
- audit release publish/rollback metadata, not private keys;
- tests for mTLS identity, path traversal, hash validation, version ordering and disabled/unavailable releases.

## Task 2 — Agent autonomous updater

Own `agent/`. Add bounded updater:

- configuration flags for release public key, current release URL (default `https://sec.tri.local:8443`), state directory and check interval;
- periodic signed manifest fetch over existing device mTLS;
- version comparison and no downgrade by default; opt-in rollback only on trusted signed rollback;
- verified downloader using bounded size, SHA-256, safe basename, root-only temp directory;
- atomic binary/unit update with backup, `systemctl daemon-reload/restart`, new heartbeat confirmation, and rollback on failure;
- report update state in heartbeat attributes;
- tests for valid upgrade, bad signature, hash mismatch, traversal, interrupted download, activation failure rollback, version downgrade rejection and no-secret/log guarantees.

## Integration

Build a new signed synthetic version, deploy server/agent code, publish signed release for a lab version, trigger upgrade on 135, confirm version change via dashboard/API, then publish a bad activation fixture and verify rollback to the previous version without losing local spool.
