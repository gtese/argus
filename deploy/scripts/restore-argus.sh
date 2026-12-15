#!/usr/bin/env bash
set -euo pipefail

crypt_bin=${ARGUS_BACKUP_CRYPT_BIN:-/usr/local/bin/argus-backup-crypt}
key_file=${ARGUS_BACKUP_KEY_FILE:-/etc/argus/backup.key}
backup_file=""
target_dir=""
target_db=""
replace_live=false
confirm_replace_live=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --backup) backup_file=${2:-}; shift 2 ;;
    --key-file) key_file=${2:-}; shift 2 ;;
    --target-dir) target_dir=${2:-}; shift 2 ;;
    --target-db) target_db=${2:-}; shift 2 ;;
    --replace-live) replace_live=true; shift ;;
    --confirm-replace-live) confirm_replace_live=true; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

[[ ${EUID} -eq 0 ]] || { echo "restore-argus.sh must run as root" >&2; exit 1; }
[[ -n "$backup_file" && -f "$backup_file" ]] || { echo "--backup FILE is required" >&2; exit 2; }
[[ -x "$crypt_bin" ]] || { echo "missing executable: $crypt_bin" >&2; exit 1; }
[[ -f "$key_file" && ! -L "$key_file" ]] || { echo "missing regular backup key: $key_file" >&2; exit 1; }
[[ $(stat -c '%a' "$key_file") == "600" || $(stat -c '%a' "$key_file") == "400" ]] || { echo "backup key permissions must be 0600 or 0400" >&2; exit 1; }

if $replace_live; then
  $confirm_replace_live || { echo "live replacement requires --confirm-replace-live" >&2; exit 1; }
  target_dir=${target_dir:-/}
  target_db=${target_db:-argus}
  [[ "$target_dir" == "/" && "$target_db" == "argus" ]] || { echo "live replacement only permits target dir / and database argus" >&2; exit 1; }
else
  [[ -n "$target_dir" && -n "$target_db" ]] || { echo "isolated restore requires --target-dir and --target-db" >&2; exit 2; }
  [[ "$target_dir" == /* && "$target_dir" != "/" ]] || { echo "isolated target dir must be a non-root absolute path" >&2; exit 1; }
  [[ "$target_db" =~ ^[a-z][a-z0-9_]{2,62}$ && "$target_db" != "argus" ]] || { echo "isolated target DB must be a safe name different from live database" >&2; exit 1; }
fi

if [[ -f "$backup_file.sha256" ]]; then
  ( cd "$(dirname "$backup_file")" && sha256sum -c "$(basename "$backup_file").sha256" )
fi

work=$(mktemp -d /tmp/argus-restore.XXXXXX)
cleanup() { find "$work" -depth -delete 2>/dev/null || true; }
trap cleanup EXIT
chmod 0700 "$work"

"$crypt_bin" decrypt "$key_file" "$backup_file" "$work/payload.tar"
if tar -tf "$work/payload.tar" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
  echo "backup contains an unsafe path" >&2
  exit 1
fi
mkdir -p "$work/payload"
tar -C "$work/payload" -xf "$work/payload.tar"
( cd "$work/payload" && sha256sum -c payload-integrity.sha256 )
grep -qx 'schema_version=1' "$work/payload/server-info.txt" || { echo "unsupported backup schema" >&2; exit 1; }

if $replace_live; then
  systemctl stop argus-server
  runuser -u postgres -- pg_restore --clean --if-exists --no-owner --role=argus --exit-on-error \
    --dbname=argus < "$work/payload/postgres.dump"
  tar -C / -xf "$work/payload/config.tar"
  systemctl daemon-reload
  systemctl start argus-server
  nginx -t && systemctl reload nginx
  echo "Live Argus restore complete"
  exit 0
fi

if [[ -e "$target_dir" ]] && [[ -n "$(find "$target_dir" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
  echo "isolated target directory must be absent or empty: $target_dir" >&2
  exit 1
fi
install -d -m 0700 "$target_dir"
tar -C "$target_dir" -xf "$work/payload/config.tar"
install -D -m 0600 "$work/payload/table-counts.txt" "$target_dir/.argus-backup/table-counts.txt"

if runuser -u postgres -- psql -Atqc "SELECT 1 FROM pg_database WHERE datname='$target_db'" | grep -q 1; then
  echo "isolated target database already exists: $target_db" >&2
  exit 1
fi
runuser -u postgres -- createdb -O argus "$target_db"
runuser -u postgres -- pg_restore --no-owner --role=argus --exit-on-error --dbname="$target_db" < "$work/payload/postgres.dump"
echo "Isolated restore complete: database=$target_db directory=$target_dir"
