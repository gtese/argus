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

## Optional gateway summary relay on 253

The Squid gateway at `172.16.10.253` remains an independent service. The
collector does not modify `/etc/squid/squid.conf`, routing, firewalld, Nginx,
VPN configuration, or gateway domain lists. It reads only
`/var/log/squid/ai-proxy-access.log` and
`/var/log/squid/strict-access.log`.

Build the standalone binary from the Argus repository:

```bash
cd agent
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -o argus-gateway-relay ./cmd/argus-gateway-relay
```

On 253, install it as `/usr/local/bin/argus-gateway-relay`. Create a dedicated
account with supplemental membership in the Squid log group:

```bash
groupadd --system argus-gateway
useradd --system --gid argus-gateway --groups squid \
  --home-dir /var/lib/argus-gateway-relay --shell /sbin/nologin argus-gateway
install -d -o argus-gateway -g argus-gateway -m 0700 /var/lib/argus-gateway-relay
setfacl -m u:argus-gateway:rx /var/log/squid
setfacl -m u:argus-gateway:r \
  /var/log/squid/ai-proxy-access.log /var/log/squid/strict-access.log
setfacl -d -m u:argus-gateway:r-- /var/log/squid
install -o root -g root -m 0644 deploy/systemd/argus-gateway-relay.service \
  /etc/systemd/system/argus-gateway-relay.service
```

The Squid log directory is owned by the `squid` user rather than a shared
group, so supplemental `squid` group membership alone is insufficient. The
explicit read/traverse ACL above admits only the dedicated relay account; the
default ACL carries read access to newly created logs after rotation.

Install the enterprise TLS CA used by `sec.tri.local` as
`/etc/pki/ca-trust/source/anchors/argus-tri-ca.crt` and run
`update-ca-trust` if it is not already trusted on 253. The service unit uses
that file explicitly to verify the Argus HTTPS certificate.

Create a token in the Argus **外发通道** page. Transfer it through a protected
channel into a mode-0600 file owned by `argus-gateway`, enroll, and remove
that file:

```bash
chown argus-gateway:argus-gateway /run/argus-gateway-enroll.token
chmod 0600 /run/argus-gateway-enroll.token
sudo -u argus-gateway /usr/local/bin/argus-gateway-relay enroll \
  --server https://sec.tri.local \
  --state-dir /var/lib/argus-gateway-relay \
  --token-file /run/argus-gateway-enroll.token
unlink /run/argus-gateway-enroll.token
systemctl daemon-reload
systemctl enable --now argus-gateway-relay
```

The enrollment response must contain `role=gateway`; the executable refuses
ordinary agent tokens. The service performs mTLS to
`https://sec.tri.local:8443` and never takes a Squid lock, edits Squid
configuration, or restarts Squid. Verify it with:

```bash
systemctl status argus-gateway-relay
journalctl -u argus-gateway-relay --no-pager -n 50
```

`/var/lib/argus-gateway-relay/relay-state.json` is mode 0600 and contains
committed offsets, a pending signed batch during an upload failure, and
bounded coverage-gap records for unavailable, truncated, rotated, oversized,
or invalid log input. Compressed rotated files are not read. To roll back,
run `systemctl disable --now argus-gateway-relay`; Squid and its existing
logs continue unchanged.
