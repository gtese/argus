# Argus backup and recovery

## Scope and objectives

The daily backup contains:

- a PostgreSQL custom-format dump of the `argus` database (events, alerts,
  rules, assets, audit, release telemetry);
- `/etc/argus/argus.env`, issuing CA material, server and agent systemd units;
- the current `/opt/argus/bin/argus-server` and signed release directory;
- the Argus Nginx virtual host and wildcard TLS materials if present;
- SHA-256 integrity metadata for files in `/var/lib/argus/archive`.

The backup payload is encrypted with AES-256-GCM using a 32-byte key stored
separately at `/etc/argus/backup.key` (mode `0600`). The key is never placed
inside the backup directory or payload. Before relying on backups, the
operator must escrow that key outside the server in a protected offline
credential store.

Recovery objectives remain RPO 24 hours and RTO 4 hours. At least 14 daily
backups are retained. A lost server can be reconstructed by installing
Argus and the encryption tool, restoring `/etc/argus/backup.key`, then using
the restore script.

## Installation

Build and install the small static encryption helper:

```bash
cd deploy/tools
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  GOWORK=off go build -o /usr/local/bin/argus-backup-crypt ./backupcrypt
chmod 0755 /usr/local/bin/argus-backup-crypt
```

Install scripts and units:

```bash
install -m 0755 deploy/scripts/backup-argus.sh /usr/local/sbin/backup-argus.sh
install -m 0755 deploy/scripts/restore-argus.sh /usr/local/sbin/restore-argus.sh
install -m 0755 deploy/scripts/verify-backup-restore.sh /usr/local/sbin/verify-backup-restore.sh
install -m 0644 deploy/systemd/argus-backup.service /etc/systemd/system/
install -m 0644 deploy/systemd/argus-backup.timer /etc/systemd/system/
```

Create the key once (or copy the escrowed key during disaster recovery):

```bash
/usr/local/sbin/backup-argus.sh --init-key
systemctl daemon-reload
systemctl enable --now argus-backup.timer
```

## Manual backup and verification

```bash
/usr/local/sbin/backup-argus.sh
/usr/local/sbin/verify-backup-restore.sh
```

The verification script restores into a unique isolated PostgreSQL database
and temporary directory, compares row counts for core tables, and removes
the isolated target. It never overwrites the live database.

## Restore

Safe isolated restore:

```bash
/usr/local/sbin/restore-argus.sh \
  --backup /var/backups/argus/latest \
  --target-dir /var/tmp/argus-recovered \
  --target-db argus_recovered
```

Replacing the live instance is an explicit two-flag operation and is not
part of routine verification:

```bash
/usr/local/sbin/restore-argus.sh \
  --backup /var/backups/argus/latest \
  --replace-live --confirm-replace-live
```

Perform a documented isolated recovery exercise at least quarterly and check
that the externally escrowed key can decrypt the selected backup.
