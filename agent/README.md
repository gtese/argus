# Argus Agent

The Rocky Linux 8 agent enrolls with a one-time token, creates its own ECDSA
P-256 key, uploads signed batches over mTLS, and reads system state without
modifying firewall, package, account, or sudo configuration.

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
- argument redaction before events enter the batch;
- at most 2,048 processes, 4,096 sockets, 8,192 file-descriptor entries, and
  1,024 queued records; a full queue drops the oldest record and reports the
  loss. A classic BPF socket filter limits packet hints to IPv4 DNS and
  HTTP/TLS/proxy ports.

The eBPF programs are loaded from verified in-process instructions, so the
client package has no clang build-time dependency. If the kernel rejects a
probe, the collector continues in the read-only `proc_authlog_fallback` mode
and marks the batch with `client.degraded` and
`ebpf_tracepoint_collector_unavailable`. It never claims full coverage when a
probe fails. The collector does not inspect business files and masks the real
EDA/NAS directories in the systemd mount namespace.

Run policy collection at an interval of at least one second:

```bash
argus-agent run --server https://sec.tri.local:8443 \
  --server-ca /etc/pki/ca-trust/source/anchors/argus-tri-ca.crt \
  --state-dir /var/lib/argus-agent \
  --behavior-interval 10s --proxy-ip 172.16.10.253
```

## Content DLP

When `--content-enabled` is true (the default), Argus attaches bounded eBPF
uprobes at OpenSSL's `SSL_write`/`SSL_write_ex` and libcrypto's
`EVP_EncryptUpdate` plaintext boundaries. A kernel-side 16-byte process-name
allowlist is checked before any application buffer is read; processes outside
the allowlist are never copied into a perf record.

- A transport call is split into bounded 216-byte perf samples up to 17,280
  bytes per call. Larger calls are explicitly marked as truncated. Userspace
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
- Content-defined fingerprints use full lowercase 64-hex HMAC-SHA-256
  digests. The HMAC key is provisioned separately with a mode-0600
  `--fingerprint-key-file`. The signed digest-only bundle can be loaded with
  `--fingerprint-bundle`, or refreshed automatically from the mTLS endpoint
  `/agent/v1/fingerprints/current` using `--fingerprint-public-key`.

Verified on Rocky Linux 8: dynamically linked `curl`, Python `urllib` over
OpenSSL, and OpenSSL's EVP encryption path. `wget` and Git HTTPS share the
OpenSSL boundary but remain marked `unknown` until version-specific tests
pass. `ssh`/`scp`/`sftp`/`rsync` EVP adapters are attempted but not yet
verified and therefore remain `unknown`; no claim is made that their content
is fully inspected. Statically linked TLS, pinned/custom protocols, and IPv6
flows are unsupported and are never described as scanned.

Run the root-only Linux integration checks in an isolated root shell on a
kernel that permits uprobes:

```bash
ARGUS_CONTENT_INTEGRATION=1 /tmp/argus-content.test \
  -test.run 'Test(SSLWriteUprobeDetects(Curl|Python)Upload|EVPUprobeDetectsPlaintextBeforeEncryption)'
```

## Signed autonomous upgrades

When `/etc/argus/release-signing-public.key` exists, the agent periodically
checks `GET /agent/v1/releases/current` over its existing device mTLS
connection. The file contains the 32-byte Ed25519 release public key as hex or
base64 and is not itself secret. If the file is absent, updates remain
disabled and the current monitoring service continues normally.

The updater:

- verifies the detached Ed25519 signature over the exact manifest bytes;
- accepts only a newer semantic version, unless signed rollback is explicitly
  enabled for the previously installed version;
- downloads `argus-agent`, `argus-agent.service`, and `tri.local_ca.crt` into
  a root-only staging directory, enforcing size, basename, ELF/unit/CA shape,
  and SHA-256 checks;
- writes verified artifacts to its root-only state directory and starts an
  independent `systemd-run` watchdog; the running, sandboxed agent never
  writes `/usr/local/bin`, `/etc/systemd/system`, or CA trust paths directly;
- the root watchdog independently re-verifies SHA-256 digests, backs up the
  installed binary/unit/CA, installs with temporary files and atomic rename,
  restarts the service, and waits for a new-version heartbeat accepted by the
  server;
- restores the complete prior binary/unit/CA set and restarts the old version
  if the new version does not confirm before the activation deadline.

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
