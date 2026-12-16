#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "install-browser-host.sh must run as root" >&2
  exit 1
fi

binary=${1:-}
if [[ -z "$binary" || ! -f "$binary" ]]; then
  echo "usage: install-browser-host.sh <linux-amd64-argus-browser-host>" >&2
  exit 2
fi

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
firefox_manifest="$repo_root/deploy/browser-native/firefox/local.argus.bridge.json"
[[ -f "$firefox_manifest" ]] || { echo "missing Firefox native host manifest" >&2; exit 1; }

install -d -m 0755 /usr/local/libexec
install -m 0755 "$binary" /usr/local/libexec/argus-browser-host

for directory in /usr/lib64/mozilla/native-messaging-hosts /usr/lib/mozilla/native-messaging-hosts; do
  install -d -m 0755 "$directory"
  install -m 0644 "$firefox_manifest" \
    "$directory/local.argus.bridge.json"
done

chrome_extension_id=${CHROME_EXTENSION_ID:-}
if [[ -n "$chrome_extension_id" ]]; then
  if [[ ! "$chrome_extension_id" =~ ^[a-p]{32}$ ]]; then
    echo "CHROME_EXTENSION_ID must be a 32-character Chromium extension ID" >&2
    exit 1
  fi
  for directory in /etc/opt/chrome/native-messaging-hosts /etc/chromium/native-messaging-hosts; do
    install -d -m 0755 "$directory"
    printf '%s\n' \
      '{' \
      '  "name": "local.argus.bridge",' \
      '  "description": "Argus browser navigation audit bridge",' \
      '  "path": "/usr/local/libexec/argus-browser-host",' \
      '  "type": "stdio",' \
      "  \"allowed_origins\": [\"chrome-extension://${chrome_extension_id}/\"]" \
      '}' > "$directory/local.argus.bridge.json"
    chmod 0644 "$directory/local.argus.bridge.json"
  done
fi

echo "Argus browser native host installed"
