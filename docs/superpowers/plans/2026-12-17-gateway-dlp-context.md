# Gateway DLP Context Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add signed, minimal Squid gateway summaries to Argus so the console can show authoritative egress coverage without storing URLs or content.

**Architecture:** A shared contract defines normalized summaries and their hash chain. A role-bound gateway relay enrolls as its own mTLS identity, tails Squid logs, commits pending batches atomically, and posts signed batches. The server stores normalized summaries separately from endpoint events and exposes coverage and filtered audit APIs. The web console adds a dedicated egress view.

**Tech Stack:** Go 1.23, PostgreSQL 16, React/TypeScript/Vite/Vitest, Squid access-log formats, systemd.

**Spec:** `docs/superpowers/specs/2026-12-17-gateway-dlp-context-design.md`

## Global Constraints

- Monitor and audit only; no firewall, Squid, iptables, or blocking changes.
- Never access `/eda/apps`, `/eda/workspace`, or `/nas_cifs/pdk/`.
- No TLS decryption, request/response bodies, URL paths, queries, credentials, or raw log lines.
- Only gateway-role identities may submit gateway summaries.
- Preserve current agent behavior and default existing token/device roles to `agent`.
- Bound every batch, query, file read, pending batch, and response.
- Add no deployment or production-secret action to CI.

---

### Task 1: Shared gateway summary contract

**Files:**
- Create: `contracts/v1/gateway.go`
- Create: `contracts/v1/gateway_test.go`
- Modify: `contracts/v1/signature.go` only if a shared verifier helper is required.

**Interfaces:**
- Produces: `GatewaySummary`, `GatewayBatch`, `GatewayChainHash(previous string, summaries []GatewaySummary) (string, error)`, and `Validate()` methods.
- Produces: constants for allowed/blocked actions and unknown content visibility.

- [ ] Write tests that reject an empty destination, URL with path/query, invalid domain, invalid IP, invalid action/visibility/time bounds, duplicate summary IDs, >512 summaries, and gateway ID mismatch.
- [ ] Write unaffected-line tests for CONNECT-like host input and canonical domain/IP inputs; prove canonical digest stability and previous-hash changes.
- [ ] Implement strict validation and canonical JSON hashing without changing `Event` wire shape.
- [ ] Run `go test ./v1` from `contracts` and commit.

### Task 2: Role-bound enrollment

**Files:**
- Modify: `server/internal/store/store.go`
- Modify: `server/internal/store/postgres.go`, `server/internal/store/memory.go`
- Modify: `server/internal/store/migrations/` with a new `0015_gateway_dlp_context.sql`
- Modify: `server/internal/httpapi/api.go`
- Modify: enrollment/renewal tests under `server/internal/httpapi` and `server/internal/store`

**Interfaces:**
- Consumes: existing enrollment token and device records.
- Produces: `Device.Role`, `EnrollmentToken.Role`, role-checked enrollment, and role in the enrollment response.

- [ ] Add a migration with `devices.role`, `enrollment_tokens.role`, and database constraints for `agent|gateway`; defaults preserve old rows.
- [ ] Write failing tests that a normal token always enrolls `agent`, a gateway token always enrolls `gateway`, client-supplied role data has no effect, and renewal preserves the stored role.
- [ ] Modify `EnrollDevice` implementations to consume the token role inside the atomic enrollment operation. Validate token roles in `CreateEnrollmentToken`.
- [ ] Extend the admin token request with optional `role`, default `agent`; return `role` in enrollment output and keep the existing agent compatible.
- [ ] Run targeted memory and HTTP tests plus PostgreSQL integration tests when configured; commit.

### Task 3: Gateway persistence and ingestion

**Files:**
- Modify: `server/internal/store/store.go`
- Modify: `server/internal/store/postgres.go`, `server/internal/store/memory.go`
- Create: focused store files for gateway batches, summaries, and coverage.
- Modify: `server/internal/store/migrations/0015_gateway_dlp_context.sql`
- Modify: `server/internal/httpapi/api.go` and add focused gateway handlers/tests.
- Modify: `server/internal/httpapi/nginx_route_test.go` and deployment Nginx template to route `/gateway/v1/`.

**Interfaces:**
- Consumes: `v1.GatewayBatch`, `Device.Role`, existing mTLS headers and certificate verification.
- Produces: `AcceptGatewayBatch`, bounded `ListGatewaySummaries`, and gateway coverage; POST `/gateway/v1/summaries`; GET `/api/v1/gateway/summaries`; GET `/api/v1/gateway/coverage`.

- [ ] Write failing tests for an agent-role certificate rejected at the gateway endpoint, identity/CN mismatch, bad signature/chain, replayed identical batch, conflicting batch ID, duplicate summary ID, >512 summaries, oversized body, and privacy-safe persisted JSON.
- [ ] Create gateway batch/chain/summary tables and indexes. Resolve source IP against ordinary-agent devices at ingestion and store one explicit `matched|unmatched|ambiguous` state. Store `content_visibility=unknown` unconditionally.
- [ ] Implement serializable batch acceptance with replay/conflict semantics and no alert generation from tunnel metadata.
- [ ] Implement session-protected queries with bounded limits, filters, stable newest-first order, and coverage counts. Derive gateway online/offline from the existing freshness threshold and exclude gateway devices from server coverage.
- [ ] Register authenticated routes and configure Nginx routing. Run focused HTTP/store tests and PostgreSQL integration tests; commit.

### Task 4: Squid gateway relay

**Files:**
- Create: `agent/cmd/argus-gateway-relay/main.go`
- Create: `agent/internal/gatewayrelay/` parser, state, batching, runner, and tests.
- Modify: `agent/README.md`

**Interfaces:**
- Consumes: `v1.GatewayBatch`, generic enrollment/state/mTLS client APIs, gateway-role token.
- Produces: `enroll`, `run`, and `version` commands; static Linux binary.

- [ ] Write failing parser tests from synthetic default and strict Squid lines. Assert extraction and that path/query/userinfo never appear in summaries.
- [ ] Write failing state tests for deterministic UUIDs, start-at-end, partial lines, bounded batch assembly, pending-batch recovery, ack-before-commit crash, server replay, rotation/truncation coverage gaps, and unreadable files.
- [ ] Implement a strict parser with field-count, timestamp, IP, status, method, authority, numeric response-size, and size bounds. Treat everything other than allowed 2xx/3xx without `DENIED` as blocked.
- [ ] Implement atomic state with mode 0600/0700, protected private key, pending batch before send, signed chain construction, bounded retry/backoff, and no offset advancement before acknowledgement.
- [ ] Reuse the existing generic enroll/state/renew/mTLS packages. Refuse to run when the server-assigned role is not `gateway`.
- [ ] Add `gwrelay` build/version wiring without changing the existing agent binary behavior. Run `go test ./...` in `agent`; commit.

### Task 5: Egress console and gateway token action

**Files:**
- Create: `web/src/Egress.tsx`, `web/src/Egress.test.tsx`
- Modify: `web/src/api.ts`, `web/src/types.ts`, `web/src/App.tsx`, relevant styles only.

**Interfaces:**
- Consumes: the three gateway admin APIs and existing session/error handling.
- Produces: an `Egress` page, safe rendering tests, and a gateway enrollment token action.

- [ ] Write failing tests for coverage cards, freshness, matched/unmatched/ambiguous labels, action/domain filters, empty/loading/error states, blocked-by-role token creation, and absence of raw URL/query rendering.
- [ ] Add API types and client calls with runtime sanitization and no `dangerouslySetInnerHTML`.
- [ ] Build the page using existing warm paper components, with a content-visibility column whose only Squid value is “Unknown — encrypted tunnel”.
- [ ] Add a clearly labeled “Create gateway enrollment token” action showing the relay enroll command once. Add navigation and preserve existing pages.
- [ ] Run `npm test -- --run`, `npm run build`, and `npm audit`; commit.

### Task 6: Integration, documentation, and review

**Files:**
- Create: `deploy/argus-gateway-relay.service`
- Modify: README, `agent/README.md`, server docs, CI build checks.
- Add synthetic end-to-end test using the in-memory server or PostgreSQL fixture.

**Interfaces:**
- Consumes: all prior tasks.
- Produces: an operator-ready, test-verified implementation and explicit deployment instructions.

- [ ] Document gateway token creation, enrollment, read-only Squid log access, state directory, allowed log formats, no raw data, rotation behavior, and rollback.
- [ ] Add a service unit that runs unprivileged with the `squid` group and no capabilities; configure directories without changing live hosts.
- [ ] Build a Linux relay, execute a synthetic log through parser→single-use gateway enrollment→signed mTLS/memory or PostgreSQL ingestion→coverage API, then prove a path/query sentinel is absent from storage and responses.
- [ ] Run all Go tests, PostgreSQL integration tests when configured, web tests/build/audit, vet, and targeted race tests. Commit.
- [ ] Request independent security/code review, fix load-bearing findings, and leave production deployment as a separate verified step.
