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
