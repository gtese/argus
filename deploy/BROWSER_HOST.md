# Argus browser native host

The browser extension never receives the Argus device certificate or private
key. It connects to a small native messaging host, which forwards bounded
navigation metadata to `/run/argus-agent/browser.sock`. The Argus agent reads
the OS peer UID, validates and sanitizes the URL, and writes the resulting
`browser.navigation` event through the normal encrypted spool and signed mTLS
upload.

Build the Linux host:

```bash
cd agent
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o argus-browser-host ./cmd/argus-browser-host
```

Install on a Rocky server:

```bash
sudo ./deploy/scripts/install-browser-host.sh ./argus-browser-host
```

Firefox manifests are installed in the system native-messaging directories and
allow extension ID `argus-browser-bridge@tri.local`. Chromium requires the extension's
stable ID; set `CHROME_EXTENSION_ID` when running the installer to create its
manifest.

The host only forwards `browser`, URL, optional title, tab/window, transition,
and source fields. It does not log URLs. Secret-like query values and URL
fragments are removed before forwarding, and the agent validates the same rules
again.
