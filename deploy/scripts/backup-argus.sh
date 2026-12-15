#!/usr/bin/env bash
set -euo pipefail

backup_root=${ARGUS_BACKUP_ROOT:-/var/backups/argus}
key_file=${ARGUS_BACKUP_KEY_FILE:-/etc/argus/backup.key}
crypt_bin=${ARGUS_BACKUP_CRYPT_BIN:-/usr/local/bin/argus-backup-crypt}
retention_days=${ARGUS_BACKUP_RETENTION_DAYS:-14}
live_database=${ARGUS_DATABASE_NAME:-argus}

if [[ ${EUID} -ne 0 ]]; then
  echo "backup-argus.sh must run as root" >&2
  exit 1
fi

if [[ ${1:-} == "--init-key" ]]; then
  [[ -e "$key_file" ]] && { echo "backup key already exists: $key_file" >&2; exit 1; }
  install -d -m 0700 /etc/argus
  umask 077
  openssl rand -hex 32 | tr -d '\n' > "$key_file"
  chmod 0600 "$key_file"
  sync "$key_file" 2>/dev/null || sync
  echo "Created $key_file. Escrow an offline copy before relying on backups."
  exit 0
fi

[[ -f "$crypt_bin" && -x "$crypt_bin" ]] || { echo "missing executable: $crypt_bin" >&2; exit 1; }
[[ -f "$key_file" && ! -L "$key_file" ]] || { echo "missing regular backup key: $key_file" >&2; exit 1; }
[[ $(stat -c '%a' "$key_file") == "600" || $(stat -c '%a' "$key_file") == "400" ]] || { echo "backup key permissions must be 0600 or 0400" >&2; exit 1; }
[[ "$retention_days" =~ ^[0-9]+$ && "$retention_days" -ge 14 ]] || { echo "ARGUS_BACKUP_RETENTION_DAYS must be >= 14" >&2; exit 1; }

install -d -m 0700 -o root -g root "$backup_root"
work=$(mktemp -d "$backup_root/.work.XXXXXX")
cleanup() { find "$work" -depth -type f -delete 2>/dev/null || true; find "$work" -depth -type d -empty -delete 2>/dev/null || true; }
trap cleanup EXIT
umask 077
mkdir -p "$work/payload"

echo "Creating PostgreSQL custom-format dump for database $live_database"
coproc SNAP { runuser -u postgres -- psql -X -q -At -v ON_ERROR_STOP=1 --dbname="$live_database"; }
printf '%s\n' 'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;' 'SELECT pg_export_snapshot();' >&"${SNAP[1]}"
IFS= read -r snapshot_id <&"${SNAP[0]}"
[[ -n "$snapshot_id" ]] || { echo "failed to export PostgreSQL snapshot" >&2; exit 1; }
tables=(devices events alerts destination_rules admin_audit enrollment_tokens)
for table in "${tables[@]}"; do
  printf 'SELECT %s, count(*) FROM %s;\n' "'$table'" "$table" >&"${SNAP[1]}"
done
for table in "${tables[@]}"; do
  IFS= read -r line <&"${SNAP[0]}"
  printf '%s\n' "${line%%|*} ${line##*|}" >> "$work/payload/table-counts.txt"
done
runuser -u postgres -- pg_dump --snapshot="$snapshot_id" --format=custom --no-owner --dbname="$live_database" > "$work/payload/postgres.dump"
printf '%s\n' 'COMMIT;' >&"${SNAP[1]}"
exec {SNAP[1]}>&-
wait "$SNAP_PID"

config_paths=(
  "etc/argus/argus.env"
  "etc/argus/pki"
  "etc/systemd/system/argus-server.service"
  "etc/systemd/system/argus-agent.service"
  "opt/argus/bin/argus-server"
  "opt/argus/release"
  "etc/nginx/conf.d/argus.conf"
  "etc/pki/tls/certs/tri.local-wildcard.crt"
  "etc/pki/tls/private/tri.local-wildcard.key"
)
if [[ -f /etc/argus/release-signing-public.key ]]; then
  config_paths+=("etc/argus/release-signing-public.key")
fi
existing=()
for path in "${config_paths[@]}"; do
  [[ -e "/$path" && "/$path" != "$key_file" ]] && existing+=("$path")
done
tar -C / -cf "$work/payload/config.tar" -- "${existing[@]}"

archive_root=${ARGUS_ARCHIVE_DIR:-/var/lib/argus/archive}
{
  echo "# Argus archive integrity metadata"
  echo "captured_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if [[ -d "$archive_root" ]]; then
    while IFS= read -r -d '' file; do
      printf '%s  %s\n' "$(sha256sum "$file" | awk '{print $1}')" "${file#"$archive_root"/}"
    done < <(find "$archive_root" -maxdepth 1 -type f -print0 | sort -z)
  fi
} > "$work/payload/archive-integrity.txt"

{
  echo "created_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "host=$(hostname -f)"
  echo "database=$live_database"
  echo "schema_version=1"
  if [[ -x /opt/argus/bin/argus-server ]]; then
    echo "server_sha256=$(sha256sum /opt/argus/bin/argus-server | awk '{print $1}')"
  fi
} > "$work/payload/server-info.txt"

(
  cd "$work/payload"
  find . -type f ! -name payload-integrity.sha256 -printf '%P\0' | sort -z | xargs -0 sha256sum
) > "$work/payload/payload-integrity.sha256"

tar -C "$work/payload" -cf "$work/payload.tar" .
payload_hash=$(sha256sum "$work/payload.tar" | awk '{print $1}')
stamp=$(date -u +%Y%m%dT%H%M%SZ)
final_name="argus-backup-$stamp.tar.gcm"
encrypted="$work/$final_name"
"$crypt_bin" encrypt "$key_file" "$work/payload.tar" "$encrypted"
"$crypt_bin" decrypt "$key_file" "$encrypted" "$work/verify.tar"
verified_hash=$(sha256sum "$work/verify.tar" | awk '{print $1}')
[[ "$verified_hash" == "$payload_hash" ]] || { echo "backup verification hash mismatch" >&2; exit 1; }
encrypted_hash=$(sha256sum "$encrypted" | awk '{print $1}')
printf '%s  %s\n' "$encrypted_hash" "$final_name" > "$work/$final_name.sha256"
sync "$encrypted" "$work/$final_name.sha256" 2>/dev/null || sync
mv "$work/$final_name" "$backup_root/$final_name"
mv "$work/$final_name.sha256" "$backup_root/$final_name.sha256"
ln -sfn "$final_name" "$backup_root/latest"
sync "$backup_root" 2>/dev/null || sync

find "$backup_root" -maxdepth 1 -type f -name 'argus-backup-*.tar.gcm' -mtime +$((retention_days - 1)) -delete
find "$backup_root" -maxdepth 1 -type f -name 'argus-backup-*.tar.gcm.sha256' -mtime +$((retention_days - 1)) -delete

echo "Backup complete: $backup_root/$final_name"
echo "Encrypted SHA-256: $encrypted_hash"
