# Argus Phase 4: Restricted Discovery and Agent Deployment

**Goal:** Let administrators discover Rocky Linux hosts inside explicitly registered CIDRs and actively install the signed Argus agent with temporary SSH/sudo credentials while preserving least privilege and full audit.

**Spec:** `docs/superpowers/specs/2026-12-15-linux-security-management-platform-design.md`

## Hard Constraints

- Scan only pre-registered CIDRs; pilot allowlist is `172.16.50.0/24`.
- Never scan arbitrary CIDRs, exploit services, brute force credentials, or touch EDA/NAS paths.
- Discover only host reachability and SSH/service ports with rate/concurrency/time limits.
- Credentials are memory-only by default; persistent storage requires an explicit opt-in checkbox, AES-256-GCM envelope encryption with a master key outside PostgreSQL, no display/export, and use/rotation/delete audit.
- Verify SSH host keys before sending credentials; reject mismatches.
- Validate signed release manifest before uploading/installing; upload the agent and systemd unit to a temporary directory, verify hashes, install atomically, and confirm activation.
- Client registration remains a separate one-time-token mTLS flow; deployment credentials are never sent to the agent.
- No raw passwords/private keys in logs, command lines, errors, telemetry, or browser storage.

## Task 1 — Scan and deployment control plane

Own `server/`, migrations, deploy docs. Add:

- scan API: `GET /api/v1/scan/scopes`, `POST /api/v1/scan/runs`, `GET /api/v1/scan/runs`, `GET /api/v1/scan/hosts`;
- strict CIDR allowlist config and automatic exclusion of network/broadcast/platform, plus configured exclusions; bounded concurrency, rate, timeout;
- SSH host-key fingerprint discovery via TCP/banner or controlled SSH identification without auth;
- deployment API: `POST /api/v1/deployments` accepting host/address, SSH port/user/auth material, sudo method, explicit `save_credential` boolean, optional label, and a one-time-enrollment flow;
- memory-only credentials for current job; optional encrypted credential vault with independent master key, redacted responses, delete/rotate endpoints and audit;
- SSH host-key confirmation policy, strict algorithms, temporary staging, hash verification, atomic install, systemd enable/start, post-activation status, bounded retries;
- PostgreSQL integration tests with local fake SSH fixture containers/processes; no real production host in tests.

## Task 2 — Administrator UI

Own `web/`. Add scan scope/run pages, results table with service availability, deployment dialog with explicit save-credential opt-in and warning, host-key confirmation, audited deletion/rotation, and masked job progress/errors. Never store credentials in browser storage. Add tests/build/audit.

## Verification on 110

Deploy, run one bounded scan of `172.16.50.0/24`, verify excluded/address protection, and deploy/re-enroll a controlled lab Rocky node (or use 110 self only through an explicit no-op verification path without disturbing its existing agent). Verify no credentials appear in logs/DB/plain error responses.
