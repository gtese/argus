# Argus pilot deployment on 110

The pilot host is `172.16.50.110`. It already runs Nginx and PostgreSQL 16.
Argus uses its own database, Linux user, environment file, CA directory,
systemd units, and Nginx virtual host. Existing `siem.tri.local` routes are
preserved.

## Files installed on 110

- `/opt/argus/bin/argus-server`
- `/var/www/argus/` — administrator UI and downloadable agent release
- `/etc/argus/argus.env` — mode `0600`
- `/etc/argus/pki/issuing-ca.crt`, `issuing-ca.key`, `root-ca.crt`,
  `client-ca-chain.pem`
- `/etc/systemd/system/argus-server.service`
- `/etc/nginx/conf.d/argus.conf`

The root CA private key is generated and kept off 110. Only the issuing CA
certificate and key are installed on the control node.

## Database

Create a dedicated role and database as PostgreSQL superuser:

```sql
CREATE ROLE argus LOGIN PASSWORD '<generated-secret>';
CREATE DATABASE argus OWNER argus;
REVOKE ALL ON DATABASE argus FROM PUBLIC;
```

PostgreSQL listens only on loopback in the pilot. `argus-server` applies its
embedded migration transactionally at startup.

For a fresh install, provide the initial local admin password through the
`ARGUS_INITIAL_ADMIN_PASSWORD` environment variable or an interactive hidden
prompt. The installer stores only its Argon2id hash and never writes the
plaintext password to disk.

## Nginx

Install `deploy/nginx/argus.conf` as `/etc/nginx/conf.d/argus.conf`, run
`nginx -t`, reload Nginx, and allow TCP 8443 in firewalld. Port 443 is already
allowed. The agent CA chain contains the issuing CA followed by the root CA.

## Agent release files

The administrator UI links to:

- `/downloads/argus-agent`
- `/downloads/argus-agent.sha256`
- `/downloads/argus-agent.service`
- `/downloads/tri.local_ca.crt`
- `/downloads/tri.local_ca.crt.sha256`

The agent binary is built statically for `linux/amd64` with
`CGO_ENABLED=0`. The service uses `--server-ca` explicitly and masks the
real EDA/NAS directories in its mount namespace.
