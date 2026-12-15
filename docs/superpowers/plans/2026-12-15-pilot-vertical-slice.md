# Argus Pilot Vertical Slice Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver a deployable Argus pilot at `https://sec.tri.local` where a local global administrator can log in, enroll a Rocky Linux 8 server over a one-time token, and view its inventory and events.

**Architecture:** Keep `server`, `web`, and `agent` in separate directories so three agents can implement them concurrently. The Go control plane uses PostgreSQL 16 and stdlib HTTP; Nginx terminates HTTPS and mTLS; the client is a static Go binary that generates its private key locally.

**Tech Stack:** Go 1.24+, PostgreSQL 16, React/TypeScript/Vite, Nginx, systemd.

**Spec:** `docs/superpowers/specs/2026-12-15-linux-security-management-platform-design.md`

## Global Constraints

- Monitor-only pilot; no blocking, remediation, firewall edits, or patch installation.
- Never read, traverse, write, or test `/eda/apps`, `/eda/workspace`, `/nas_cifs/pdk/`.
- Never log or persist plaintext passwords, enrollment tokens, private keys, API keys, or raw outbound content.
- Admin UI: `https://sec.tri.local:443`; agent mTLS ingress: `https://sec.tri.local:8443`.
- Management and agent backend listeners bind `127.0.0.1` only.
- Database is PostgreSQL 16; server certificate reuses `/etc/pki/tls/certs/tri.local-wildcard.crt` and its private key.
- Local global admin is supported as the first login path; OIDC is the next milestone.

---

### Task 1: Persistent control plane, local admin, enrollment, and ingestion

**Files:** create `server/internal/store/*`, `server/internal/pki/*`, `server/internal/auth/*`, `server/internal/httpapi/*`, migrations, and update `server/cmd/argus-server/main.go` and `server/go.mod`.

**Interfaces:**

- `POST /api/v1/auth/login` `{username,password}` sets `argus_session`
- `GET /api/v1/me`, `GET /api/v1/dashboard`, `GET /api/v1/devices`, `GET /api/v1/events`
- `POST /api/v1/enrollment-tokens` returns `{token, expires_at}`
- `POST /agent/v1/enroll` `{token,csr_pem,hostname,ip,agent_version}` returns `{device_id,certificate_pem,ca_certificate_pem}`
- `POST /agent/v1/events` accepts a validated `contracts/v1.Batch` only when loopback Nginx supplies matching `X-Argus-Client-CN` and `X-Argus-Client-Verify: SUCCESS`

- [ ] Add migration `0001_init.sql` for `local_admins`, `sessions`, `devices`, `enrollment_tokens`, `event_batches`, `events`, and `admin_audit`.
- [ ] Add tests for Argon2id login, signed session expiry, one-time enrollment, CSR signing, event deduplication, CN mismatch rejection, and dashboard output.
- [ ] Implement configuration: `ARGUS_ADMIN_ADDR` default `127.0.0.1:8080`, `ARGUS_AGENT_ADDR` default `127.0.0.1:8081`, `ARGUS_DATABASE_URL`, `ARGUS_ADMIN_USERNAME`, `ARGUS_ADMIN_PASSWORD_HASH`, `ARGUS_SESSION_SECRET`, `ARGUS_CA_CERT`, `ARGUS_CA_KEY`.
- [ ] Provide `argus-server hash-password` and `argus-server init-ca` subcommands.
- [ ] Create PostgreSQL role/database with local-only access; run migrations transactionally on startup.
- [ ] Commit with `feat: add pilot control plane`.

### Task 2: React administrator console

**Files:** create `web/package.json`, `web/vite.config.ts`, `web/index.html`, and `web/src/*`.

**Interfaces:** consumes Task 1 JSON and cookie session.

- [ ] Build a login screen for the local global admin.
- [ ] Show dashboard totals, managed devices, software/kernel/sudo/firewall/update snapshots, recent events, and last-seen status.
- [ ] Add an enrollment-token action that displays the one-time token and generated agent install command.
- [ ] Handle 401 by returning to login; never store credentials or tokens in local storage.
- [ ] Run `npm test` and `npm run build`; commit with `feat: add Argus administrator console`.

### Task 3: Rocky Linux 8 agent enrollment and read-only inventory

**Files:** create `agent/go.mod`, `agent/cmd/argus-agent/main.go`, `agent/internal/*`, `deploy/systemd/argus-agent.service`.

**Interfaces:** consumes enrollment and event endpoints and `contracts/v1`.

- [ ] `argus-agent enroll --server --token --state-dir` generates an ECDSA P-256 key and CSR on the host, enrolls, and stores private key `0600`, certificate, and CA.
- [ ] `argus-agent run --server --state-dir --interval` sends a signed, chained batch every interval.
- [ ] Collect only hostname, OS/kernel, UID 0/sudo group members, sudoers metadata, firewalld status/rules summary, disk mount summary, installed package count, and reboot-required state.
- [ ] Never recursively inspect `/eda/apps`, `/eda/workspace`, or `/nas_cifs/pdk/`.
- [ ] Add tests using synthetic fixtures and a local `httptest` enrollment/event server.
- [ ] Build with `CGO_ENABLED=0 GOOS=linux GOARCH=amd64`; commit with `feat: add pilot Rocky agent`.

### Task 4: Integration and production deployment on 110

**Files:** create `deploy/nginx/argus.conf`, deployment/install documentation, and scripts under `deploy/`.

- [ ] Merge and review all three branches; run contracts, server, agent, and web tests.
- [ ] Create `argus` database/role on 110 and install `/opt/argus/bin/argus-server`.
- [ ] Create CA and hashed local-admin configuration in `/etc/argus/argus.env` with mode `0600`.
- [ ] Add Nginx virtual host for `sec.tri.local:443` and mTLS listener `sec.tri.local:8443`, preserving existing SIEM configurations.
- [ ] Deploy the web build, start `argus-server`, verify `/healthz`, login, token creation, and first-agent enrollment.
- [ ] Enroll the first Rocky 8 server and confirm the dashboard shows its inventory and recent event.
- [ ] Push the verified milestone to `gtese/argus`.
