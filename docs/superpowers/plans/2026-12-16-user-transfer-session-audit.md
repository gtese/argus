# User Data Transfer and Inbound Remote Session Audit

**Goal:** Focus monitoring on ordinary users exporting data through commands, tools, browsers/cloud storage, and on data returned through server-side SSH, SFTP, FTP, RDP, and VNC sessions. Stop default system-change alerting and do not add file-read monitoring.

## Scope changes

- Periodic inventory (sudo, firewall, patch, listening ports) remains for asset context.
- System configuration change alerts are disabled by default for this phase and can be re-enabled by configuration.
- No file open/read/write/delete tracepoints or recursive file-read monitoring are added.
- RDP/VNC audit is session-level plus bytes returned to the remote client; it does not claim file-level identification.

## User transfer behavior

Track interactive-user actions and their process trees:

- CLI/file transfer tools: scp, sftp, rsync, curl, wget, git, rclone/cloud CLIs, SSH, generic outbound processes;
- applications/scripts performing upload: executable, program name, user/session, destination IP/domain/port, protocol, bytes, duration, redacted URL/path;
- browser and cloud storage: browser extension navigation/upload URL evidence, target domain/IP/port, bytes when observable;
- content detection remains boundary-only (plaintext already entering an outbound path), with secret redaction and no body persistence.

## Inbound remote session return traffic

Collect accepted-session data on the server:

- SSH/SFTP/SCP: port 22 sessions, logged-in server account, remote client IP/port, server process, bytes returned to client;
- FTP: port 21 data/control connections and returned bytes;
- RDP: xrdp session process(s), account when observable, remote client, server-to-client bytes;
- VNC: 5900-5999 session process, account, remote client, server-to-client bytes;
- emit `remote.session.egress` delta samples with session identity, protocol, remote IP/port, local process/program/account, bytes transferred and visibility;
- aggregate sessions and preserve no-duplicate/resume behavior across polls; RDP/VNC mark `content_visibility=unsupported` and `audit_level=session_traffic`.

## Correlation and alerts

- External user transfers use existing whitelist/classification and URL/domain enrichment.
- Inbound remote session returns are recorded for all clients; alert when remote client is outside the whitelist or returned data exceeds a configurable threshold. Default thresholds are configurable and documented.
- Link browser navigation/upload evidence to transfer/session events by device, UID/account, domain and time window without cross-user leakage.

## Tests

- session parser fixtures for SSH/SFTP/FTP/RDP/VNC, byte delta/aggregation, account mapping and whitelist classification;
- confirmation system-change alerts are disabled by default while inventory still reports;
- no file-read/file-change hooks added;
- interactive user transfer correlation and alert evidence with domain/IP/port/program/account/URL.
