# Argus

Argus is a Rocky Linux 8 security monitoring and audit platform. Phase one is
monitor-only: it inventories sudo/root-equivalent accounts, host firewall
configuration and internal-repository patch status, observes user and egress
behavior, and inspects plaintext only after data enters an outbound path.

The approved design is in
[`docs/superpowers/specs/2026-12-15-linux-security-management-platform-design.md`](docs/superpowers/specs/2026-12-15-linux-security-management-platform-design.md).

## Local checks

```bash
make check
make test
```

The repository is a Go workspace. `contracts` contains the versioned event and
gateway-summary protocols. `server` contains the control plane, `agent`
contains the Rocky Linux endpoint client and the independent Squid
gateway-summary relay, and `web` contains the administrator console.

Gateway summaries are authenticated as a separate role, contain no raw URLs
or log lines, and remain distinct from endpoint process and content evidence.
The design is in
[`docs/superpowers/specs/2026-12-17-gateway-dlp-context-design.md`](docs/superpowers/specs/2026-12-17-gateway-dlp-context-design.md).

Do not use real `/eda/apps`, `/eda/workspace`, or `/nas_cifs/pdk/` paths in
development, tests, fixtures, or scans.
