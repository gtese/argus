# Argus Phase 6: SSH Content Coverage and Recovery

**Goal:** Extend verified outbound content inspection to the high-priority SSH transport tools and make Argus state recoverable within the approved RPO/RTO.

**Spec:** `docs/superpowers/specs/2026-12-15-linux-security-management-platform-design.md`

## Constraints

- Inspect only plaintext already entering an outbound SSH/SCP/SFTP/rsync/Git-SSH plaintext boundary; never decrypt packets or change OpenSSH.
- Never persist content or access real EDA/NAS data; use synthetic fixtures and temporary directories.
- Remain monitor-only and bounded to client performance limits.
- Backups encrypt config, database dumps, CA materials and archive integrity metadata; private master/signing keys are backed up separately from data.
- RPO 24h, RTO 4h, at least 14 days retention. Restore tests must not overwrite the live instance.

## Task 1 — Verified SSH content adapter

Own `agent/`. Validate and, where required, fix libcrypto EVP plaintext capture for `scp`, `sftp`, `rsync` and Git SSH:

- identify dynamically linked OpenSSL EVP calls used by these processes without global unrelated plaintext reads;
- bounded process allowlist and destination gating before scan;
- retain only privacy-safe `content.match` evidence;
- run synthetic isolated SSH-server tests on Rocky 8/110 or 135 for scp, sftp, rsync and git-over-ssh uploads with short and large secrets;
- update per-flow content visibility and README based on actual verified combinations; unsupported/static/pinned cases remain explicit.

## Task 2 — Encrypted backup and restore tooling

Own `deploy/`, scripts, tests/docs. Implement:

- `/usr/local/sbin` compatible backup script using `pg_dump --format=custom`, config/secret files, CA cert metadata, release manifest/signatures and archive verification metadata; keys are encrypted with age/OpenSSL-compatible AES encryption whose key is stored separately;
- atomic backup directory/file creation, checksums, manifest, failure cleanup and audit-friendly logs without secrets;
- retention 14 days, daily systemd timer and manual run support;
- restore script targeting an isolated path/database, refusing live DB unless explicit `--replace-live` plus confirmation;
- automated backup integrity test and restore into isolated PostgreSQL database/directory on 110 without touching live Argus data;
- document RPO/RTO, key separation and quarterly recovery procedure.

## Acceptance

Run real synthetic scp/sftp/rsync/git-ssh uploads on an isolated fixture and record verified visibility. Run backup on 110, verify checksum/decryption, restore into an isolated test DB, compare core table counts and verify the live instance remains unchanged.
