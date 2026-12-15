# Argus Agent

The Rocky Linux 8 agent enrolls with a one-time token, creates its own ECDSA
P-256 key, uploads signed batches over mTLS, and reads system state without
modifying firewall, package, account, or sudo configuration.

## Behavior collection

Phase 2 adds a bounded, monitor-only behavior collector:

- `/proc` process and socket metadata for `process.exec`, `process.exit`, and
  `network.connect`;
- `/var/log/secure` tailing for SSH session start/end, authentication failure,
  and sudo execution;
- argument redaction before events enter the batch;
- at most 2,048 processes, 4,096 sockets, 8,192 file-descriptor entries, and
  1,024 queued records; a full queue drops the oldest record and reports the
  loss.

The pilot build currently uses the read-only `proc_authlog_fallback` mode and
marks every affected batch with `client.degraded` and the reason
`ebpf_tracepoint_collector_unavailable`. It never claims full eBPF coverage.
This mode may miss very short-lived processes or connections. The collector
does not inspect business files and masks the real EDA/NAS directories in the
systemd mount namespace.

Run policy collection at an interval of at least one second:

```bash
argus-agent run --server https://sec.tri.local:8443 \
  --server-ca /etc/pki/ca-trust/source/anchors/argus-tri-ca.crt \
  --state-dir /var/lib/argus-agent \
  --behavior-interval 10s --proxy-ip 172.16.10.253
```
