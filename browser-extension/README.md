# Argus browser navigation extension

This WebExtensions package reports only top-level navigation URL metadata to
the local Argus agent through the `local.argus.bridge` Native Messaging host.
It does not read page content, cookies, form fields, keystrokes, or screenshots,
and it never receives the device mTLS private key.

The shared core is used by both targets:

- `firefox/manifest.json` — Firefox Manifest V2 wrapper;
- `chromium/manifest.json` — Chromium Manifest V3 service-worker wrapper.

## Captured events

- `webNavigation.onCommitted` for main-frame navigations;
- `webNavigation.onHistoryStateUpdated` for SPA URL changes;
- `tabs.onActivated` to capture the URL of the newly active tab.

Only `http` and `https` URLs are accepted. URL usernames/passwords and fragments
are removed. Query parameter values with names indicating tokens, secrets,
passwords, credentials, sessions, signatures, API keys, or authorization codes
are replaced with `[REDACTED]`. Other path and query values are retained for
enterprise audit.

## Build and test

```bash
cd browser-extension
npm test
npm run build
```

The build creates:

- `dist/argus-browser-firefox.xpi`
- `dist/argus-browser-chromium.zip`
- staging directories under `dist/firefox` and `dist/chromium`

The Chrome package is source-compatible but is not deployed to Chrome in the
Firefox-first pilot. Enterprise Firefox builds may require an organization-
signed XPI according to the installed Firefox edition's extension policy.

The extension never logs full URLs. Connection errors are retried with bounded
backoff, and at most 256 messages are queued in memory while the native host
is unavailable.
