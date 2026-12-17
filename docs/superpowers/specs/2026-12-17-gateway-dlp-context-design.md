# Gateway session summaries for DLP context

## Goal

Add authoritative, privacy-safe egress observations from the existing Squid
gateway to Argus. A gateway observation answers which server spoke to which
destination, whether the policy allowed it, and when. Argus continues to use
the endpoint agent for user, process and content evidence. The two sources are
kept distinct and are correlated only through explicit identifiers.

This is an audit-only increment. It does not block traffic and does not change
iptables, Squid, firewalld, or any production configuration.

## Constraints

- Phase one remains monitor and audit only.
- Never read, traverse, test, or modify `/eda/apps`, `/eda/workspace`, or
  `/nas_cifs/pdk/`.
- Never decrypt TLS or persist HTTP paths, query strings, request bodies,
  response bodies, credentials, or raw proxy log lines.
- The platform accepts only gateway observations: time, source address, target
  host/IP and port, method, allow/deny decision, policy label, duration, and
  response byte count. A parsed URL is reduced to scheme and authority before
  it reaches memory or storage.
- Gateway observations are authenticated as a role-bound device using a
  one-time enrollment token, locally generated key, Argus-issued per-source
  certificate, mTLS, signed hash chain, idempotent batch IDs, and replay
  handling.
- A client enrolled with the ordinary agent role cannot submit gateway
  observations.
- Gateway records are observations, not proof of file transfer or inspected
  content. `content_visibility` is always `unknown` for Squid CONNECT
  summaries.
- Source-IP correlation is explicit. A registered server IP with exactly one
  ordinary agent mapping is `matched`; no mapping is `unmatched`; multiple
  mappings are `ambiguous`. Correlation never guesses a different server.

## Data contract

`contracts/v1` owns `GatewaySummary` and `GatewayBatch`. A summary uses a
deterministic UUID, a collection time, source IP, optional source port, target
domain or destination IP, target port, protocol, `allowed`/`blocked` action,
optional policy label and duration, and optional response bytes. At least one
destination identity is required. Domains are lower-case DNS names without a
scheme, path, query, fragment, credentials, or trailing dot. IP addresses are
parsed and canonicalized. Raw arbitrary attributes are not accepted.

The batch uses a canonical chain hash over summaries, counter-based ECDSA or
RSA signature compatible with the existing device signature verifier, a
unique batch ID, and the issuing gateway device ID. Duplicate batch IDs with
the same gateway and hash are idempotent replays. A conflicting hash is a
conflict. Duplicate summary IDs in a new, valid chain are rejected.

## Device role and enrollment

Devices gain a role: `agent` or `gateway`. Enrollment tokens also carry a
role. The role is written from the server-side token record during enrollment;
it is never accepted from a device-supplied request field. Existing tokens and
devices default to `agent`, preserving compatibility. The ordinary enrollment
response adds the server-assigned role; the generic agent ignores it, while
the relay requires `gateway`.

The admin token API may explicitly request `{"role":"gateway"}`. The web UI
provides a separate action for creating a gateway enrollment token and shows
the matching relay command. Gateway devices are excluded from server asset
health counts and shown in the egress coverage panel.

## Ingestion and storage

`POST /gateway/v1/summaries` is served by the authenticated agent listener and
uses the existing Nginx mTLS verification headers. The server requires the
certificate CN to equal the batch gateway ID, verifies that the enrolled
device role is `gateway`, verifies the certificate fingerprint and public key
signature, checks the previous chain hash inside a serializable transaction,
and records the server receive time. Limits are 512 summaries and 2 MiB per
batch.

PostgreSQL stores gateway batches, chain state, and normalized summaries in
dedicated tables. The summary keeps the original source IP and the resolved
source-device mapping at ingestion time. No raw log event is stored. Memory
store behavior mirrors PostgreSQL for HTTP and unit tests.

`POST /gateway/v1/heartbeat` is an empty mTLS-only liveness request for the
same role-bound gateway identity. It updates only `devices.last_seen_at`.
Without it a healthy gateway with quiet logs would appear offline after the
normal freshness threshold. An idempotent summary replay also refreshes
liveness because the server received a valid authenticated request.

Squid access logs do not expose bytes uploaded by a client through CONNECT.
The relay therefore records `response_bytes` only when the log field is a
number and never labels it as outbound upload volume or content evidence.

## Gateway relay

`argus-gateway-relay` is a separate executable in the existing agent module.
It enrolls with a gateway-role token, stores its private key with mode 0600,
renews its certificate using the existing generic renewal flow, and talks only
through its own mTLS client.

The relay tails configured Squid access logs. It supports the existing Squid
default log and `strict_audit` format. For every line it:

1. parses only the timestamp, elapsed time, client IP, status, method, URL
   authority, hierarchy/server, and numeric response size;
2. reduces HTTP URLs to scheme and hostname, reduces CONNECT targets to host
   and port, drops user info, path, query, fragment, credentials, and raw line;
3. maps 2xx/3xx status without `DENIED` to `allowed`, and all other status or
   explicit `DENIED` tags to `blocked`;
4. creates a deterministic summary UUID from gateway ID, log source key, file
   identity, and byte offset so retries remain idempotent;
5. writes a pending batch containing offsets, chain hash, and summaries
   atomically before network delivery;
6. advances committed offsets and chain state only after a successful signed
   response, replaying the identical pending batch after a crash or lost
   acknowledgement.

When no summary is ready for delivery, the relay sends an mTLS liveness
heartbeat every 30 seconds. Heartbeat failures use the same bounded retry
backoff as upload failures and never modify log offsets.

The relay starts new log sources at the current end offset unless
`--start-at-beginning` is explicitly supplied. A file rotation or truncation
records an explicit coverage gap and restarts at the beginning of the new
file only when its creation time is after the last committed position; it
never silently asserts continuity. The relay never reads compressed rotated
files.

## Admin API and UI

Authenticated admin APIs:

- `GET /api/v1/gateway/summaries` returns bounded, newest-first summaries with
  filters for source device, correlation state, action, and domain;
- `GET /api/v1/gateway/coverage` returns registered gateways, online state,
  last seen time, summary totals, matched/unmatched/ambiguous counts, and
  content-visibility counts.

The web console gets an `Egress` page using the existing warm paper visual
system. It shows gateway freshness, last-24-hour observation counts,
correlation gaps, and a filterable table. Every row states whether content was
visible. Unmatched and ambiguous rows are visually distinct and link to the
source IP, never to an invented hostname or person. The page never renders
raw URLs or log lines.

## Testing and operations

Tests cover canonicalization, URL/authority stripping, signature and chain
verification, role binding, certificate mismatch, duplicate/conflicting
batches, idempotent replay, IP correlation states, current/expired/offline
gateways, filters, bounded input, and the guarantee that paths and queries do
not enter stored JSON or API responses.

Relay tests use synthetic Squid log lines and temporary files; they cover both
formats, denied requests, URL stripping, invalid lines, deterministic IDs,
offset recovery, atomic pending batches, lost acknowledgements, retry, and
rotation gaps. Integration tests run against PostgreSQL 16 when the existing
`ARGUS_TEST_DATABASE_URL` is present.

Deployment remains a separate, explicitly verified step because the current
relay host is `172.16.10.253`, outside the control plane. Documentation
provides a systemd unit, protected directories, read-only access to the two
Squid logs, gateway token creation, enrollment, verification, and rollback.
