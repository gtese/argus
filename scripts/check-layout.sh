#!/usr/bin/env bash
set -euo pipefail

required=(
  "agent/go.mod"
  "contracts/go.mod"
  "deploy/tools/go.mod"
  "server/go.mod"
  "go.work"
)

for path in "${required[@]}"; do
  if [[ ! -f "$path" ]]; then
    echo "missing required path: $path" >&2
    exit 1
  fi
done
