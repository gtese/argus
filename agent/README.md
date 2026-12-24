# Argus Agent

The Rocky Linux 8 agent enrolls with a one-time token, creates its own ECDSA
P-256 key, uploads signed batches over mTLS, and reads system state without
modifying firewall, package, account, or sudo configuration.

## User transfer and remote-session audit

This phase focuses on ordinary users exporting data instead of high-frequency
system configuration or file-read monitoring. No file open/read/write/delete
tracepoint is installed.

- `--session-focused` (default true) keeps authenticated non-system UIDs,
  transfer tools and browsers while filtering daemon process/network noise.
  Authentication, sudo, browser, content and remote-session-return records are
  always retained.
- `--session-egress` (default true) samples accepted SSH TCP sessions with
  read-only `ss -tinp` metadata. Byte volume alone is never treated as a file
  transfer.
- `remote.session.egress` is emitted only when an SSH session has a process-
  confirmed file transfer descendant such as `sftp-server`, `scp`, or `rsync`.
  Records include the confirmed transfer process, server account/UID,
  cumulative session bytes, per-poll delta and session age. Raw payloads are
  never read.
- Human `tar` and `zip` executions retain their complete bounded command line
  (up to 256 arguments and 64 KiB) in `process.exec`, with known password or
  token values redacted. When these tools confirm an SSH return, the same
  sanitized argument array is attached to the remote-egress evidence as
  `transfer_args`, preserving archive names, options and file paths.
- Client-to-server uploads are permitted without generating return alerts.
  The collector suppresses `rsync` receivers (no `--sender`), `tar` extraction
  or local-archive operations, `scp` sink (`-t`) and local `zip` progress.
  Their `process.exec` records remain in the audit trail. Server-side senders
  such as `rsync --sender`, `tar czf -`, `scp -f` and stdout archive streams
  continue to produce remote-return evidence.
- For `sftp-server` returns, an optional `sys_enter_openat` eBPF probe filters
  in-kernel to the `sftp-server` process and reports read-only file opens. The
  agent resolves the already-open regular file through `/proc/<pid>/fd`
  metadata to record only `file_name` and exact `file_size_bytes`; it never
  reads file contents, traverses directories, or records paths. System
  library/config opens are ignored. If the descriptor closes before metadata
  resolution, the event still reports `bytes_out_delta` as transferred bytes
  and leaves the exact file size unavailable.
- `--rdp-file-channel` (default true) collects confirmed RDP file return
  events. The root agent discovers only log files currently open by a process
  whose resolved executable is a trusted installed `xrdp-chansrv`, verifies
  the transfer line UID against that process UID, and parses only explicit
  `S2C: Transferred a file` lines. It records account, PID, session/display,
  filename, full source path and client attribution reconstructed from the
  root-owned `/var/log/xrdp.log`. It never opens, stats, or reads the source
  file and never stores contents. Offsets are kept in
  `/var/lib/argus-agent/rdp-channel-state.json`; an incomplete final line is
  retried after the newline arrives.
- Plain SSH terminal output, RDP/VNC desktop frames, clipboard text traffic,
  and raw protocol bytes are not audited as file return. RDP creates a
  confirmed event only for explicit server-to-client file transfers;
  client-to-server copies are ignored by this outbound-return collector.
- Periodic sudo/firewall/patch/listening-port inventory remains available as
  low-frequency asset context.

## Behavior collection

Phase 2 adds a bounded, monitor-only behavior collector:

- eBPF tracepoints for `sched_process_exec`, `sched_process_exit`, and
  `sys_enter_connect` when the Linux kernel permits loading them;
- `/proc` process and socket metadata for `process.exec`, `process.exit`, and
  `network.connect`;
- `/var/log/secure` tailing for SSH session start/end, authentication failure,
  and sudo execution;
- bounded domain-evidence parsing for DNS answers, TLS ClientHello SNI,
  cleartext HTTP `Host`, and proxy `CONNECT` targets. Headers are parsed in
  memory and raw payloads are discarded; TLS is never decrypted;
- proxy connections without an argv domain wait up to five seconds for the
  plaintext `CONNECT` target or TLS SNI on the exact source-port flow before
  emitting the event. This links the process identity to the actual external
  domain. If no domain is observed, the event is emitted with
  `domain_enrichment=proxy_connect_unresolved` rather than silently dropped;
- argument redaction before events enter the batch;
- at most 2,048 processes, 4,096 sockets, 65,536 file-descriptor entries
  (4,096 per process), 8,192 queued records, and 2,048 records drained per
  collection; a full queue drops the oldest record and reports the loss. A
  classic BPF socket filter limits packet hints to IPv4 DNS and
  HTTP/TLS/proxy ports.

The eBPF programs are loaded from verified in-process instructions, so the
client package has no clang build-time dependency. If the kernel rejects a
probe, the collector continues in the read-only `proc_authlog_fallback` mode
and marks the batch with `client.degraded` and
`ebpf_tracepoint_collector_unavailable`. It never claims full coverage when a
probe fails. The collector does not inspect business files and masks the real
EDA/NAS directories in the systemd mount namespace.

Runtime diagnostics are reported separately from collector failures. Normal
counters such as captured content, scans with no match, expected internal or
unsupported-process exclusions, and bounded capture truncation remain in the
heartbeat's `behavior_diagnostics` field. `client.degraded` alerts are emitted
only when a collector enters a real degraded state, its failure set changes,
or new actual loss is observed. Every heartbeat still reports the current
`behavior_degraded` and `behavior_reasons` values, and a collector recovers
after a clean interval.

Trusted container runtime bootstrap processes (`runc` and
`containerd-shim-runc-v2`) running from fixed system paths inside the host
`containerd.service` or `docker.service` cgroup are excluded from
`process.exec`. The container entrypoint's own process and network events are
still subject to the existing session filter: service processes, users'
transfer tools, and network connections remain collected, so this removes
container lifecycle noise without creating a new blind spot for the workload's
activity.

Run policy collection at an interval of at least one second:

```bash
argus-agent run --server https://sec.tri.local:8443 \
  --server-ca /etc/pki/ca-trust/source/anchors/argus-tri-ca.crt \
  --state-dir /var/lib/argus-agent \
  --behavior-interval 10s --proxy-ip 172.16.10.253
```

## Content DLP

When `--content-enabled` is true (the default), Argus attaches bounded eBPF
uprobes at OpenSSL's `SSL_write`/`SSL_write_ex`, libcrypto's
`EVP_EncryptUpdate`/`EVP_CipherUpdate`/`EVP_Cipher`, and GnuTLS's
`gnutls_record_send` plaintext boundaries. A kernel-side 16-byte process-name
allowlist is checked before any application buffer is read; processes outside
the allowlist are never copied into a perf record.

- A transport call is split into bounded 216-byte perf samples up to 34,560
  bytes per call, covering the observed OpenSSH 8.x EVP calls (maximum
  16,400 bytes in the Rocky Linux 8 fixture). Larger calls are explicitly
  marked as truncated. The capture queue holds 4,096 events and the perf
  reader uses a larger bounded ring so multi-packet SSH transfers are not
  dropped. Userspace
  scans chunks in stream order and zeroes every copy after scanning.
- Rules cover common credential/token/private-key patterns, source-code
  indicators, and chip RTL indicators.
- Events contain rule IDs, content class, match count, and only the first 16
  hex characters of a keyed HMAC-SHA-256 evidence digest. They never contain
  matched text, argv, headers, or HTTP bodies.
- The destination is resolved before scanning. Loopback/private traffic and
  internal `.local` domains are skipped; proxy traffic requires an observed
  non-internal target domain. Short-lived processes use the behavior
  collector's recent-flow cache.
- OpenSSH performs the cipher work in an `ssh` child process for
  `scp`, `sftp`, `rsync` and Git-over-SSH. Argus attributes an observed
  stream to the initiating tool without retaining SSH packets or command
  arguments.
- Content-defined fingerprints use full lowercase 64-hex HMAC-SHA-256
  digests. The HMAC key is provisioned separately with a mode-0600
  `--fingerprint-key-file`. The signed digest-only bundle can be loaded with
  `--fingerprint-bundle`, or refreshed automatically from the mTLS endpoint
  `/agent/v1/fingerprints/current` using `--fingerprint-public-key`.

Verified on Rocky Linux 8.10 on 2026-12-15:

| Tool | Plaintext boundary | Content status |
|---|---|---|
| dynamically linked `curl` | OpenSSL `SSL_write` | scanned |
| Python `urllib` over OpenSSL | OpenSSL `SSL_write` | scanned |
| `scp` | OpenSSH via libcrypto `EVP_Cipher` | scanned; attributed as `scp` |
| `sftp` | OpenSSH via libcrypto `EVP_Cipher` | scanned; attributed as `sftp` |
| `rsync` over SSH | OpenSSH via libcrypto `EVP_Cipher` | scanned; attributed as `rsync` |
| `openssl enc` | `EVP_EncryptUpdate` | scanned |
| `wget` | GnuTLS `gnutls_record_send` | scanned |
| Git over SSH | OpenSSH EVP stream is observed, but Git zlib-compresses pack data | `unknown`; no content claim |

Git over HTTPS uses the OpenSSL user-space boundary but remains `unknown`
until a version-specific push acceptance test passes. Git pack compression
also prevents reliable plaintext content detection over SSH with the default
configuration. Statically linked TLS, pinned/custom protocols, IPv6 flows,
and compressed SSH payloads are never described as scanned.

Run the root-only Linux integration checks in an isolated root shell on a
kernel that permits uprobes:

```bash
ARGUS_CONTENT_INTEGRATION=1 /tmp/argus-content.test \
  -test.run 'Test(SSLWriteUprobeDetects(Curl|Python)Upload|EVPUprobeDetectsPlaintextBeforeEncryption|GnuTLSUprobeDetectsWgetUpload|SSHTransportContentCoverage)'
```

## Gateway summary relay

`argus-gateway-relay` is a separate binary for an egress gateway such as
`172.16.10.253`. It enrolls with a role-bound gateway token, then tails the
existing Squid `ai-proxy-access.log` and `strict-access.log`. It does not edit
Squid, routing, firewalld, Nginx, or gateway domain lists.

The relay submits only normalized metadata to
`/gateway/v1/summaries`: time, client and target addresses/domain/port,
method-derived protocol, allow/deny, policy label, duration, and numeric
response size. It strips user info, paths, queries, fragments, and raw lines
before constructing a summary. CONNECT content remains unknown because the
tunnel is not decrypted. Squid's response byte field is never represented as
client upload volume.

```bash
argus-gateway-relay enroll --server https://sec.tri.local \
  --state-dir /var/lib/argus-gateway-relay --token-file /root/gateway.token
argus-gateway-relay run --server https://sec.tri.local:8443 \
  --state-dir /var/lib/argus-gateway-relay
```

The relay writes a pending signed batch and next log positions atomically
before transmission. It advances committed positions only after a successful
platform acknowledgement, so a lost acknowledgement causes an identical
idempotent replay and refreshes gateway liveness. When the logs are quiet, the
relay sends a separate mTLS liveness heartbeat every 30 seconds so a healthy
collector is not shown as offline. Partial final lines remain unread until
Squid writes their newline. Rotation and truncation create bounded local
coverage-gap records in
`relay-state.json`; compressed rotated files are not read. The service does
not retain the raw access log in its state directory.

## Signed autonomous upgrades

When `/etc/argus/release-signing-public.key` exists, the agent periodically
checks `GET /agent/v1/releases/current` over its existing device mTLS
connection. The file contains the 32-byte Ed25519 release public key as hex or
base64 and is not itself secret. If the file is absent, updates remain
disabled and the current monitoring service continues normally.

The updater:

- verifies the detached Ed25519 signature over the exact manifest bytes;
- rejects trailing JSON, invalid timestamps, non-monotonic `published_at`,
  stale release sequences, and downgrades by default;
- accepts downgrade only when both `--allow-signed-rollback` and a newly
  published manifest carry an explicit signed rollback intent:

  ```json
  {
    "version": "1.9.0",
    "release_sequence": 9,
    "published_at": "2026-12-15T10:00:00Z",
    "rollback": {"from_version": "2.0.0", "to_version": "1.9.0"}
  }
  ```

  The rollback manifest must be newer than the highest accepted
  `published_at`/sequence, target the immediately previous version, and name
  the currently running version as `from_version`. Replaying an archived
  release is rejected;
- downloads `argus-agent`, `argus-agent.service`, and `tri.local_ca.crt` into
  a root-only staging directory, enforcing size, basename, ELF/unit/CA shape,
  and SHA-256 checks;
- writes verified artifacts to its root-only state directory and starts an
  independent `systemd-run` watchdog; the running, sandboxed agent never
  writes `/usr/local/bin`, `/etc/systemd/system`, or CA trust paths directly;
- the root watchdog independently re-verifies SHA-256 digests, backs up the
  installed binary/unit/CA, installs with temporary files and atomic rename,
  syncs files and directories for power-loss safety, restarts the service,
  and waits for a heartbeat generated by the new binary and accepted by the
  server. Heartbeats replayed from an old pending batch carry their original
  `agent_version` and cannot confirm the new version;
- restores the complete prior binary/unit/CA set and restarts the old version
  if the new version does not confirm before the activation deadline.
- Download/5xx scheduling failures use bounded exponential retry without
  permanently suppressing a release; signature/version/hash failures remain
  non-retryable.

Relevant flags:

```text
--release-url https://sec.tri.local:8443
--release-public-key-file /etc/argus/release-signing-public.key
--update-check-interval 15m
--update-activation-window 5m
--allow-signed-rollback=false
```

The release signing private key must remain offline. Release download failures
do not affect event delivery or the running agent binary.

The optional Linux systemd integration check is:

```bash
ARGUS_UPDATER_SYSTEMD_INTEGRATION=1 go test ./internal/updater \
  -run TestSystemdTransientWatchdog -count=1
```

On 2026-12-15 this transient `systemd-run` test passed on Rocky Linux 8.10
on `172.16.50.110`. A full signed upgrade and forced activation rollback of
the installed `argus-agent.service` remains an integration-stage check after
the Phase 5 server release endpoints are deployed.

The current-release endpoint normally returns the exact signed manifest bytes
as the response body with the detached signature in:

```text
X-Argus-Release-Signature: base64(Ed25519 signature)
```

For compatible servers it may instead return either JSON envelope:

```json
{"manifest_b64":"...","signature_b64":"..."}
```

or:

```json
{"manifest":"{\"version\":\"...\",...}","signature":"base64(Ed25519 signature)"}
```

The decoded manifest bytes must be identical to the bytes signed by the
offline release key. The signature is not recomputed from a re-marshaled JSON
object. Artifacts are fetched from
`/agent/v1/releases/{version}/artifacts/argus-agent`,
`.../argus-agent.service`, and `.../tri.local_ca.crt`.

## Encrypted offline spool

The agent stores collected events under `/var/lib/argus-agent/spool`:

- `spool.key` is a random 32-byte per-device AES key with mode `0600`;
- every queue entry and the pending replay batch are AES-256-GCM encrypted,
  with priority/time-bound additional authenticated data;
- entries are bounded to 64 events and 1 MiB, and the default total cap is
  1,024 MiB (`--spool-max-bytes`), including entries, the pending replay
  batch, quarantine files and incomplete atomic-write files;
- high-priority authentication, sudo, inventory, content findings and client
  health are retained ahead of process/network detail; when the cap is reached
  the oldest low-priority entries are evicted first;
- eviction records event counts, priority counts and the oldest/newest dropped
  timestamps, which are reported in heartbeat attributes. These loss and
  corruption counters are encrypted on disk, survive agent restarts and
  remain cumulative until an explicit server acknowledgement protocol is
  added;
- unsent batches are signed and persisted before upload. A crash after server
  acceptance replays the exact batch idempotently; corrupt entries are moved
  to `spool/quarantine` and reported instead of blocking the uploader.
  Quarantine is independently bounded to 10% of the queue cap (at most
  64 MiB) and files older than seven days are removed.

Pending entries are protected from capacity eviction. Legacy
`pending-batch.json` adoption uses a deterministic entry ID and is safe to
retry if the process exits after storing the encrypted entry or after writing
the encrypted pending batch but before deleting the legacy file.

At the default cap, entries are retained for at least 72 hours when the event
volume fits. Collection continues while the platform is unreachable, and the
uploader drains queued entries when connectivity returns.

## Network-context submission policy

The agent classifies its up interfaces before choosing upload timing:

- corporate: `172.16.50.0/24`, `172.16.10.0/24`, `192.168.9.0/24`;
- VPN: `10.1.1.0/24`; VPN wins when a VPN interface and another matching
  interface are both present;
- external: any other non-loopback address or when no approved interface is
  present.

Defaults are 30-second normal uploads on the corporate network, 60-second
uploads over VPN, and five-minute retries while external/unreachable, growing
with bounded backoff to 30 minutes. A change in detected context wakes the
uploader immediately. Authentication failures, sudo calls and content matches
use the shorter high-priority interval; ordinary heartbeat, process and
network detail do not. Collection and encrypted spooling continue on every
network, so VPN loss or external operation never stops local evidence
retention. All CIDRs and intervals are configurable with the `--corporate-*`,
`--vpn-*`, `--external-*` and `--context-refresh-interval` flags.

## Device certificate renewal

Device certificates are issued for 90 days. At startup, and every six hours
while running, the agent checks the local certificate and starts renewal when
30 days or fewer remain.

Renewal generates a new ECDSA P-256 key locally, submits only the CSR to
`POST /agent/v1/renew` using the existing device mTLS certificate, validates
the returned certificate identity, issuer, client-auth usage, public key and
validity window, and then atomically replaces local enrollment files. A
root-only rollback journal protects against a crash in the middle of the
three-file replacement. If renewal fails, the current valid certificate and
state remain active and monitoring continues. After a successful runtime
renewal, the agent exits cleanly through its service cancel signal so systemd
starts it again with the new private key and certificate.
