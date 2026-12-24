# Argus control plane

The control plane runs on loopback listeners behind Nginx:

- `127.0.0.1:8080` — administrator API;
- `127.0.0.1:8081` — enrollment, event and fingerprint APIs.

## Phase 3 configuration

`ARGUS_FINGERPRINT_PUBLIC_KEY` enables signed digest-only fingerprint bundle
import. It is the 32-byte Ed25519 public key encoded as hex or base64.
`ARGUS_FINGERPRINT_ALLOWED_KEY_IDS` is an optional comma-separated allowlist
of HMAC key IDs that administrators may activate. The server never receives
or distributes HMAC keys.

The archive worker is enabled only when all three values are present:

- `ARGUS_ARCHIVE_DIR` — private archive directory, mode `0700`;
- `ARGUS_ARCHIVE_ENCRYPTION_KEY` — 32-byte AES-256 key, hex or base64;
- `ARGUS_ARCHIVE_SIGNING_KEY` — 32-byte Ed25519 seed, hex or base64.

Optional values:

- `ARGUS_ARCHIVE_ONLINE_DAYS` (default `30`);
- `ARGUS_ARCHIVE_RETENTION_DAYS` (default `180`);
- `ARGUS_ARCHIVE_INTERVAL` (default `1h`);
- `ARGUS_ARCHIVE_BATCH_SIZE` (default `5000`, maximum `50000`);
- `ARGUS_ARCHIVE_DRY_RUN` (default `false`).

Archive files use zstd compression, AES-256-GCM encryption, Ed25519
signatures, a ciphertext SHA-256 and a chain hash that binds each segment to
its predecessor. A segment is synced, renamed, fsynced in its directory,
read back from the final path, decrypted, decompressed and counted before the
source events are deleted. Segments committed immediately before a crash are
revalidated and marked verified at the start of the next worker run.
Encryption and signing keys must be generated independently and stored
outside PostgreSQL.

## Fingerprint bundle signing

A bundle is an Ed25519-signed JSON object containing `version`, `key_id`,
`algorithm: "hmac-sha256-cdc-v1"`, `issued_at`, `digests` and `signature`.
Each digest is a lowercase 64-character HMAC-SHA-256 value. The signature is
base64 over the following UTF-8 bytes (LF after every line):

```text
argus-fingerprint-bundle-v1
<version>
<key_id>
<algorithm>
<issued_at in UTC RFC3339Nano>
<sorted unique digests joined by LF>
```

The administrator import/list responses never return digest values.
Verified agents fetch the current bundle from the mTLS-only endpoint
`/agent/v1/fingerprints/current`.

## Signed agent release distribution

The signed release directory contains `manifest.json`, `manifest.sig`,
`argus-agent`, `argus-agent.service`, and `tri.local_ca.crt`.

- `GET /agent/v1/releases/current` requires an enrolled device's mTLS headers
  and returns the exact signed manifest bytes. The detached signature is in
  `X-Argus-Release-Signature` (Base64), and the active version is in
  `X-Argus-Release-Version`.
- `GET /agent/v1/releases/{version}/artifacts/{name}` streams only a validated
  artifact from the active signed release. Only `argus-agent`,
  `argus-agent.service`, and `tri.local_ca.crt` are accepted; the validated
  SHA-256 is returned in `X-Argus-Artifact-SHA256`.
- `GET /api/v1/releases/status` summarizes the active release, deployed and
  previous versions, update states, failed target versions, and rollback
  counts for administrators.

Agent heartbeats may report `agent_version`, `update_state`,
`previous_version`, `update_target_version` (or `target_version`),
`rollback_count`, `update_error`, and `last_release_check_at` (or
`release_checked_at`). These fields are bounded and appear in the release
status API. A transition into `rolled_back` writes a `release.rollback` audit
record; startup activation of a verified release writes `release.publish`.

### HMAC key configuration and rotation

The HMAC key is deliberately separate from the Ed25519 bundle-signing key and
is never stored in PostgreSQL or sent by the server. The data owner generates
a 32-byte random key locally, gives it a short `key_id`, computes digests with
the current bundle algorithm, and ships the key directly to approved agents
over a controlled offline channel. Each agent records the same `key_id` and
refuses a downloaded bundle whose key ID has no matching local key.

To rotate a key:

1. create a new offline HMAC key with a new `key_id`;
2. configure each agent with both the old and new key IDs during the overlap;
3. add the new key ID to `ARGUS_FINGERPRINT_ALLOWED_KEY_IDS` and restart the
   control service;
4. publish a new signed bundle with a later `issued_at`; the current bundle
   is selected by `issued_at DESC, version DESC`, so importing an older
   signed bundle later cannot replace it;
5. wait for agents to confirm the new bundle, then remove the old key from
   agents and from the server allowlist.

Rollback is an explicit new signed bundle with a later `issued_at` and a new
version. The server does not silently switch back to an older import merely
because that older bundle was uploaded more recently. Signed bundles and
their key IDs remain available for audit until their normal retention policy
removes them.

## Content evidence

`content.match` events require verified actor/process/flow evidence, a
scanned `ContentEvidence` object, with the original process behavior stored
separately. `process.args` must be omitted from `content.match`; attributes
are limited to the documented tool/capture metadata; masked hashes must be
hex digests. Raw bodies, snippets and arbitrary free-text attributes are
rejected before storage.

## Administrator APIs

- `GET /api/v1/fingerprints`
- `POST /api/v1/fingerprints/import`
- `GET /api/v1/archive/status`
- `GET /api/v1/archive/segments`
- `POST /api/v1/archive/run` (`{"dry_run": bool}`)
- `POST /api/v1/archive/{id}/verify`
- `GET /api/v1/alerts/stream` — newest 200 raw security events for the live
  alert console; each connection occurrence is a separate row. Proxy
  occurrences include their resolved domain when `CONNECT` or SNI supplied it.
  If the agent has not resolved a domain, the stream may attach explicitly
  labelled gateway observations from the same source server and a four-second
  time window; those fallback values are never presented as exact
  process-to-domain attribution.
- `GET /api/v1/posture/remote-summary` — complete server-side aggregate for
  remote SSH/SFTP/RDP returns. It counts unique sessions separately from raw
  poll samples, sums `bytes_out_delta`, normalizes account names and returns
  24 hourly activity buckets. Supported filters are `since`, `device_id`,
  `risk` and `q`. Explicit client-to-server upload operations are excluded
  from return totals while remaining available as execution audit records.

All mutation requests retain exact `Origin` enforcement and write an audit
record.

## Gateway egress summaries

Gateway collectors enroll with a one-time token whose server-assigned role is
`gateway`. A token without that role cannot submit summary batches. Gateway
collectors use the same per-source ECDSA key, Argus-issued certificate, mTLS
connection, canonical hash chain, idempotent batch ID, and replay semantics as
server agents, through the separate endpoint:

- `POST /gateway/v1/summaries`
- `POST /gateway/v1/heartbeat`

A gateway batch contains 1–512 bounded metadata summaries. Each summary has a
collection time, source IP, target domain or IP/port, protocol, allow/block
decision, optional policy label and duration, and optional Squid response
bytes. Raw URLs, paths, queries, credentials, bodies, and log lines are not
part of the contract. Server-side validation and storage label all Squid
tunnel content `unknown`.

The platform correlates a summary to a registered ordinary server only when
exactly one server agent has the observed source IP. Zero matches are
`unmatched`; multiple matches are `ambiguous`. Gateway identities are excluded
from server asset and offline counts.

Administrator endpoints:

- `GET /api/v1/gateway/summaries` with bounded filters `source_device_id`,
  `correlation_state`, `action`, `domain`, and `limit` (maximum 200);
- `GET /api/v1/gateway/coverage` for gateway freshness and 24-hour counts.

These APIs expose audit evidence and never change Squid, routing, firewalls,
or gateway domain lists.

## Phase 4 discovery and deployment configuration

- `ARGUS_SCAN_ALLOWED_CIDRS` defaults to `172.16.50.0/24`. Requested scopes
  must be `/24` or narrower and fully contained in a registered prefix.
- `ARGUS_SCAN_EXCLUDED_IPS` defaults to `172.16.50.110`; network, broadcast,
  and `ARGUS_PLATFORM_IP` are excluded automatically.
- Scanning only probes TCP 22, 443, and 8443 with bounded concurrency, rate,
  and timeout. SSH identification performs a key exchange to record the host
  key and sends no password, private key, or keyboard-interactive response.
- `ARGUS_CREDENTIAL_MASTER_KEY` is a 32-byte AES-256 key encoded as hex or
  base64. It must be stored outside PostgreSQL and enables explicit
  "save credential" requests. Unsaved credentials exist only in the active
  job's memory and are cleared when the job returns.
- Saved credentials are bound to credential ID as AES-GCM additional data.
  API responses expose metadata only. Rotation, use, and deletion are audited.
- Saved credentials default to their original host. Cross-host reuse requires
  a persistent `reuse_allowed` authorization on the credential, an explicit
  per-deployment confirmation, the same username and port, a target inside the
  registered scan scope, and a successful mandatory audit write before the
  deployment can start.
- `ARGUS_RELEASE_DIR` must contain `manifest.json`, `manifest.sig`,
  `argus-agent`, `argus-agent.service`, and `tri.local_ca.crt`.
  `ARGUS_RELEASE_PUBLIC_KEY` is the 32-byte Ed25519 key used to verify the
  exact manifest bytes. Every listed SHA-256 digest is verified again on the
  target host before privileged installation.
- A deployment requires `confirm_host_key: true` and the exact SHA-256
  fingerprint from the latest scan. A mismatch aborts before authentication.
- Credentials are sent to `sudo -S` and enrollment tokens through stdin or
  temporary mode-0600 files; they are never included in SSH command text or
  deployment errors.

Administrator endpoints:

- `GET /api/v1/scan/scopes`
- `POST /api/v1/scan/runs`, `GET /api/v1/scan/runs`, `GET /api/v1/scan/runs/{id}`
- `GET /api/v1/scan/hosts?run_id=...`
- `GET /api/v1/credentials`, `DELETE /api/v1/credentials/{id}`,
  `POST /api/v1/credentials/{id}/rotate`
- `POST /api/v1/deployments`, `GET /api/v1/deployments`,
  `GET /api/v1/deployments/{id}`

The deployment worker creates the one-time enrollment token internally,
uploads the verified agent, CA, and unit to a mode-0700 temporary directory,
runs mTLS enrollment, enables/starts the systemd service, waits for the first
heartbeat, and removes staging files on both success and failure.

## Phase 7 alert rules

The background rule engine evaluates every minute by default:

- inventory baselines for sudo/root-equivalent accounts, sudoers digests and
  firewall state; first observations establish baselines and do not alert;
- newly added root-equivalent accounts, sudoers/group changes, firewall
  changes, newly allowed firewall ports and optional non-loopback listener
  entries when supplied in inventory;
- client offline after 15 minutes, certificate expiry within 30 days,
  encrypted spool usage at or above 80%, dropped events, and quarantined
  corrupt spool entries;
- asset IP mismatches, failed scan/deployment/archive jobs, administrative
  credential failures, host-key mismatches and credential revocation events.
- process-confirmed SSH file transfer return (`remote.session.egress`): alerts
  only when the agent confirms an `sftp-server`, `scp`, `rsync`, or equivalent
  file-transfer child process. Plain terminal output and RDP/VNC desktop bytes
  are never classified as file transfer by volume alone. For `tar` and `zip`,
  the sanitized command-line array is stored as `transfer_args` alongside the
  return evidence.
- verified RDP file return (`remote.session.egress`, `protocol=rdp`): alerts
  when `xrdp-chansrv` reports an explicit server-to-client transferred file.
  The alert includes account, display/session, filename, source path, peer
  address when available and client computer name. It does not claim content
  visibility or read the transferred file.

Inventory change alerts are disabled by default during the user-transfer
monitoring phase. Inventory events continue to be stored for asset context and
can be re-enabled without changing collection.

Unchanged periodic inventory is suppressed by the agent before upload; first
observations and digest changes remain audit-visible. Client heartbeats are
still signed, validated, checked for sequence continuity and used to update
device presence and client-health rules, but are marked internal and excluded
from `/api/v1/events` and dashboard recent events.

Patch state remains display-only and does not generate alerts. Alert evidence
contains bounded metadata only; saved credential material is never included.
The background rule engine is monitor-only and does not modify hosts.

Optional environment settings:

- `ARGUS_ALERT_INTERVAL` — default `1m`, minimum `1s`;
- `ARGUS_CLIENT_OFFLINE_AFTER` — default `15m`, minimum `1m`;
- `ARGUS_CERTIFICATE_WARNING` — default `720h` (30 days);
- `ARGUS_QUEUE_WARNING_PERCENT` — default `80`, range `(0,100]`.
- `ARGUS_SYSTEM_CHANGE_ALERTS` — default `false`; set `true` to re-enable
  sudo/firewall/root-account change alerts;
- `ARGUS_REMOTE_SESSION_ALERT_BYTES` — default `1048576`; return-traffic alert
  threshold for remote clients that match the destination whitelist.

## Process alert whitelist

Administrators manage exact executable-path exceptions through:

- `GET /api/v1/process-whitelist`;
- `POST /api/v1/process-whitelist` with `executable`, `label`, `reason` and
  optional `enabled` (defaults to `true`);
- `DELETE /api/v1/process-whitelist/{id}` with a required `reason`.

The migration seeds `/usr/sbin/chronyd`. Entries must be canonical absolute
paths; basenames, relative paths, dot segments, wildcards, control characters
and trailing/leading whitespace are rejected. Matching is exact and
case-sensitive. An active entry suppresses only `external_destination` alert
generation for that executable. Raw network events remain stored and
searchable. Content matches, remote-session return traffic, sudo/account
changes and credential alerts are never suppressed. Process-whitelist create
and delete operations are written to the administrator audit log.

## Alert-center query API

`GET /api/v1/alerts` accepts `status`, `category`, `severity`, `device_id`,
`from`, `to`, `q`, `limit` and opaque `cursor`. Categories are `egress`,
`remote_session`, `content`, `account`, `host_config`, `client`, `operations`
and `other`. The response contains `alerts`, `has_more`, `next_cursor` and
facet counts for categories, severities, statuses and devices. Results sort by
severity and then last-seen time.
