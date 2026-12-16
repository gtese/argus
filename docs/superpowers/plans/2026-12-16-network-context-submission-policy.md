# Argus Network-Context Submission Policy

**Goal:** Change event submission behavior by the client's current network context while keeping local collection and encrypted spooling continuous, with a hard 1 GiB spool limit and immediate replay when connectivity returns.

## Approved network classification

- Corporate: `172.16.50.0/24`, `172.16.10.0/24`, `192.168.9.0/24`
- VPN: `10.1.1.0/24`
- External: any other non-internal network; platform remains internal-only, so events are spooled locally until VPN/corporate connectivity returns
- VPN takes precedence when a VPN interface and another interface are both present
- Config may override these CIDRs, but target VLANs must still be classified as corporate/VPN as above

## Submission policy

- Corporate: 30-second normal batch interval; security-relevant events next batch immediately
- VPN: 60-second normal batch interval; compressed/rate-conscious uploads and no high-frequency retry storms
- External/unreachable: 5-minute initial retry with bounded exponential backoff to 30 minutes; no data loss, collection continues locally
- Any network-context change wakes the sender immediately so VPN/internal reconnection replays queued events without waiting for a long backoff
- Context detection is advisory for scheduling only and never changes what is collected, redacted, or alerted

## Spool limit

- Default hard limit changes from 2 GiB to 1 GiB.
- When full, oldest entries are evicted; security-relevant entries are retained ahead of low-value process/network detail within the hard budget.
- Overflow counts/time ranges remain durable and are reported after reconnection.

## API/config

- Agent flags for corporate/VPN CIDRs, context-specific normal/high/retry intervals and spool max bytes.
- Heartbeat fields: `network_context`, `submission_interval_seconds`, `spool_max_bytes`, `spool_bytes`.
- Tests for interface classification, VPN precedence, external backoff, immediate wake on context change, 1 GiB default, eviction order and no collection loss.
