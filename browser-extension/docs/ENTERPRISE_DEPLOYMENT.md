# Enterprise deployment

The browser extension talks only to the native host named
`local.argus.bridge`. The native host runs as the browser user and forwards
the bounded navigation record to the local Argus agent.

## Native host manifests

Linux Firefox looks for:

```text
~/.mozilla/native-messaging-hosts/local.argus.bridge.json
```

Chromium and Chrome look under their respective
`NativeMessagingHosts/local.argus.bridge.json` directories. The Firefox
manifest allows extension ID `argus-browser-bridge@tri.local`. A Chromium
manifest must list the deployed extension's `chrome-extension://<id>/` origin.

The deployed native executable path in the pilot is:

```text
/usr/local/libexec/argus-browser-host
```

The host manifest and extension ID must be managed through enterprise browser
policy so employees cannot replace the extension or native host with a
look-alike. The agent socket additionally checks the local peer UID.

## Install and verify

1. Deploy the agent and native host.
2. Install the native messaging manifest for the managed browser profile.
3. Install the packaged XPI through the organization's Firefox extension
   policy or an authorized signed distribution channel.
4. Restart Firefox.
5. Visit a controlled `https://example.com/path?token=synthetic&view=summary`
   page.
6. Confirm the platform displays the sanitized URL with
   `url_source=browser_extension`, `view=summary` retained, and `token` redacted.

Do not install a developer build into browsers that enforce signed-extension
policy by disabling browser security settings. Use an enterprise-signed XPI or
the managed policy channel approved for the browser edition.
