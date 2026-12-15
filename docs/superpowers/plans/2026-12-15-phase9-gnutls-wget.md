# Argus Phase 9: GnuTLS Plaintext Coverage for wget

**Goal:** Verify and support `wget` on Rocky Linux 8, whose TLS stack is GnuTLS, while preserving the existing no-decryption/no-body-retention content boundary.

## Requirements

- Add a bounded process-allowlisted uprobe at GnuTLS plaintext send boundary (`gnutls_record_send`/supported equivalent used by wget) only for approved executable names.
- Copy bounded plaintext chunks, scan in memory, zero buffers, and emit only privacy-safe content evidence.
- No raw bodies, URLs with secrets, keys, or EDA/NAS directory access.
- Attach failures degrade wget content coverage explicitly to unknown/unsupported without affecting monitoring.
- Validate with a real synthetic wget HTTPS upload on Rocky Linux 8/110 and add deterministic tests for library discovery, allowlisting, boundary splitting, visibility and no plaintext persistence.
