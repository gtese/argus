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

When `--content-enabled` is true (the default), Argus attaches a bounded eBPF
uprobe only to OpenSSL's `SSL_write`/`SSL_write_ex` plaintext boundary. It
supports dynamically linked `curl`, `wget`, Git HTTPS, and Python HTTPS tools
that use the configured OpenSSL library. It does not decrypt TLS, install a
trust root, or save matched content.

- Each perf sample contains only process identity and at most 216 bytes of
  write-buffer data; userspace scans it immediately and zeroes the buffer.
- Rules cover common credential/token/private-key patterns, source-code
  indicators, and chip RTL indicators.
- Events contain rule IDs, content class, match count, and a keyed 64-bit
  masked digest. They never contain matched text or HTTP headers/bodies.
- Local/private destinations are skipped unless the flow is through the
  configured proxy; short-lived process metadata falls back to the eBPF
  comm/UID captured in the sample.
- Content-defined fingerprints use keyed HMAC-SHA-256 digests. An offline
  signed bundle can be loaded with `--fingerprint-bundle` and an Ed25519
  public-key file with `--fingerprint-public-key`.

Current coverage limitation: statically linked TLS runtimes, SSH transports
such as `scp`/`rsync`/Git SSH, pinned/custom protocols, and IPv6 flows do not
pass through this OpenSSL `SSL_write` boundary. They retain behavior and
destination events and are marked unsupported rather than decrypted.

Run the root-only Linux integration checks in an isolated root shell on a
kernel that permits uprobes:

```bash
ARGUS_CONTENT_INTEGRATION=1 /tmp/argus-content.test \
  -test.run 'TestSSLWriteUprobeDetects(Curl|Python)Upload'
```
