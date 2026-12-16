# Browser URL Alert Enrichment

**Goal:** Show destination IP/domain, port, executable path, program name, account, and URL in external alerts. Use network-visible metadata where possible and a cross-browser WebExtension plus native bridge for browser page URLs.

## Semantics

- HTTPS URL path/query is not recovered from the network and TLS is not decrypted.
- Browser extension reports top-level navigation URL/title and browser identity through Native Messaging to the local Argus agent.
- Native messaging core uses WebExtensions `webNavigation`/`tabs` APIs shared by Firefox and Chromium; platform manifests wrap the same core.
- URL evidence is stored as scheme, host, optional port, path, and redacted query. Secret-like query values are replaced with `[REDACTED]`; fragment values are not stored.
- Browser telemetry is advisory audit evidence and never feeds allow/block decisions. A user can spoof their own browser URL; alerts label the source and confidence.
- Agent remains the only mTLS sender. Extension never receives device keys or platform credentials.
- Existing EDA/NAS path protections remain unchanged.

## Task 1 — Alert schema and server enrichment

Own `server/`, migrations. Extend alerts/API/UI JSON with:

- `destination_ip`, `destination_domain`, `destination_port`;
- `program_name` derived from executable basename;
- `url`, `url_visibility` (`observed`, `unknown`, `unsupported`), `url_source`;
- `browser`, `pid`, `tab_id` when available.

When a `network.connect` external event arrives, populate IP/domain/port/program/account. When a `browser.navigation` event arrives for an external host, correlate to recent external alerts (same device/account, within five minutes; domain match first), attach URL and browser evidence, or create a browser external-navigation alert if no network alert can be matched. Never overwrite stronger network evidence with weaker browser evidence. Tests for correlation, time window, URL sanitization, no cross-device/cross-user leakage.

## Task 2 — Agent native bridge and browser event emission

Own `agent/`, `deploy/`. Add root Unix socket listener with user peer credential capture, strict message size/rate limits, URL canonicalizer/sanitizer, and conversion into `browser.navigation` events (device ID/sequence/signature via normal batch path). Include `browser`, URL, optional title, tab/window, transition/source in bounded attributes.

Add a small cross-platform native messaging host executable installed under `/usr/local/libexec/argus-browser-host`:

- browser native-messaging length-prefixed JSON on stdin/stdout;
- forwards only allowed message fields to the local agent socket;
- reconnects safely and never logs full URLs;
- install manifests for Firefox and Chromium native messaging discovery.

Tests for socket peer UID, malformed/oversized input, rate limit, URL redaction, event construction, native protocol framing, unavailable agent behavior.

## Task 3 — Generic browser extension

Own `browser-extension/`. Implement a shared WebExtensions core using `webNavigation` and `tabs`, emitting top-level navigation/committed/history-state events and active-tab changes (deduplicated). Include Firefox extension manifest and Chromium MV3 wrapper around shared core. Add packaging scripts for Firefox XPI and Chrome extension ZIP, enterprise deployment documentation, and local Node tests for navigation filtering/deduplication/sanitized output. No page content/keylogging/cookies/tab screenshots.

## Acceptance

Deploy server/agent/native host, publish agent release, verify existing external alerts display IP/domain (when observable), port, executable path, program name and account. Install extension in the Firefox profile on 135, visit a synthetic external HTTP/HTTPS URL, and confirm the alert shows sanitized URL with `url_source=browser_extension`; verify another local user cannot submit events for a different UID.
