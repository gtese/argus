#!/usr/bin/env bash
set -euo pipefail

backup_root=${ARGUS_BACKUP_ROOT:-/var/backups/argus}
backup=${1:-$backup_root/latest}
[[ -f "$backup" ]] || { echo "backup not found: $backup" >&2; exit 1; }
backup=$(readlink -f "$backup")
[[ ${EUID} -eq 0 ]] || { echo "verify-backup-restore.sh must run as root" >&2; exit 1; }

db="argus_restore_test_$(date -u +%Y%m%d%H%M%S)"
target_dir=$(mktemp -d /tmp/argus-restore-target.XXXXXX)
rmdir "$target_dir"
cleanup() {
  runuser -u postgres -- dropdb --if-exists "$db" >/dev/null 2>&1 || true
  [[ ! -d "$target_dir" ]] || find "$target_dir" -depth -delete 2>/dev/null || true
}
trap cleanup EXIT

/usr/local/sbin/restore-argus.sh --backup "$backup" --target-dir "$target_dir" --target-db "$db"

tables="devices events alerts destination_rules admin_audit enrollment_tokens"
for table in $tables; do
  expected=$(awk -v name="$table" '$1 == name {print $2}' "$target_dir/.argus-backup/table-counts.txt")
  restored=$(runuser -u postgres -- psql -Atqc "SELECT count(*) FROM $table" "$db")
  [[ "$expected" == "$restored" ]] || { echo "count mismatch for $table: backup=$expected restored=$restored" >&2; exit 1; }
  echo "$table backup=$expected restored=$restored"
done
echo "Backup restore verification passed"
