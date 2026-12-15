# Argus Phase 8: Automatic Device Certificate Renewal

**Goal:** Renew enrolled device certificates over existing mTLS before expiry so devices remain monitored and certificate-expiry alerts reflect real lifecycle events.

## Requirements

- New device certificates are valid 90 days; renewal begins at 30 days remaining.
- Agent generates a new ECDSA P-256 private key and CSR locally; private keys never leave the host.
- `POST /agent/v1/renew` on the 8443 mTLS ingress accepts only authenticated enrolled device identity and updates only that device's public key, fingerprint and certificate metadata.
- Agent validates returned certificate CN/device ID, CA chain, ClientAuth usage, validity and key match before atomically replacing state; failed renewal keeps the old valid certificate and continues reporting.
- Reuse existing Nginx mTLS verification and exact CN extraction; never expose renewal on unauthenticated 443 admin listener.
- Audit success/failure without private keys; tests for renewal window, wrong CN, invalid CA, expired/revoked identity, atomic state replacement, immediate use of new cert and no secret persistence.

## Verification

Deploy server/Nginx update, publish an updater-capable agent version, verify both 110 and 135 replace near-expiry 30-day certs with 90-day certs, mTLS uploads continue, and server cert-expiry alert clears.
