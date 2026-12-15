#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "install-pilot.sh must run as root" >&2
  exit 1
fi

bundle=${1:-}
if [[ -z "$bundle" || ! -d "$bundle" ]]; then
  echo "usage: install-pilot.sh <bundle-directory>" >&2
  exit 2
fi

required=(
  "$bundle/argus-server"
  "$bundle/web/index.html"
  "$bundle/pki/root-ca.crt"
  "$bundle/pki/issuing-ca.crt"
  "$bundle/pki/issuing-ca.key"
  "$bundle/pki/client-ca-chain.pem"
  "$bundle/argus-server.service"
  "$bundle/nginx-argus.conf"
  "$bundle/downloads/argus-agent"
  "$bundle/downloads/argus-agent.sha256"
  "$bundle/downloads/argus-agent.service"
  "$bundle/downloads/tri.local_ca.crt"
  "$bundle/downloads/tri.local_ca.crt.sha256"
)
for path in "${required[@]}"; do
  [[ -f "$path" ]] || { echo "missing bundle file: $path" >&2; exit 1; }
done

if [[ -e /etc/argus/pki/root-ca.key ]]; then
  echo "refusing: root CA private key must not exist on the control node" >&2
  exit 1
fi

getent passwd argus >/dev/null || useradd --system --home-dir /var/lib/argus --shell /sbin/nologin argus
install -d -m 0755 /opt/argus/bin /var/www/argus /etc/argus/pki
install -d -m 0700 -o argus -g argus /var/lib/argus
install -d -m 0755 /var/www/argus/downloads

install -m 0755 "$bundle/argus-server" /opt/argus/bin/argus-server
cp -r "$bundle/web/." /var/www/argus/
cp -r "$bundle/downloads/." /var/www/argus/downloads/
chmod -R u=rwX,go=rX /var/www/argus

install -m 0644 -o root -g root "$bundle/pki/root-ca.crt" /etc/argus/pki/root-ca.crt
install -m 0644 -o root -g root "$bundle/pki/issuing-ca.crt" /etc/argus/pki/issuing-ca.crt
install -m 0600 -o argus -g argus "$bundle/pki/issuing-ca.key" /etc/argus/pki/issuing-ca.key
install -m 0644 -o root -g root "$bundle/pki/client-ca-chain.pem" /etc/argus/pki/client-ca-chain.pem

if [[ ! -f /etc/argus/argus.env ]]; then
  db_password=$(openssl rand -hex 24)
  session_secret=$(openssl rand -hex 32)
  if [[ -n "${ARGUS_INITIAL_ADMIN_PASSWORD:-}" ]]; then
    admin_password=$ARGUS_INITIAL_ADMIN_PASSWORD
  elif [[ -t 0 ]]; then
    read -rsp "Initial password for the local admin: " admin_password
    echo
  else
    echo "set ARGUS_INITIAL_ADMIN_PASSWORD or run interactively to provide the initial local admin password" >&2
    exit 1
  fi
  [[ ${#admin_password} -ge 8 ]] || { echo "initial admin password must be at least 8 characters" >&2; exit 1; }
  admin_hash=$(printf '%s' "$admin_password" | /opt/argus/bin/argus-server hash-password)

  if ! runuser -u postgres -- psql -Atqc "SELECT 1 FROM pg_roles WHERE rolname='argus'" | grep -q 1; then
    runuser -u postgres -- psql -v ON_ERROR_STOP=1 >/dev/null <<SQL
CREATE ROLE argus LOGIN PASSWORD '${db_password}';
SQL
  else
    runuser -u postgres -- psql -v ON_ERROR_STOP=1 >/dev/null <<SQL
ALTER ROLE argus WITH LOGIN PASSWORD '${db_password}';
SQL
  fi
  if ! runuser -u postgres -- psql -Atqc "SELECT 1 FROM pg_database WHERE datname='argus'" | grep -q 1; then
    runuser -u postgres -- createdb -O argus argus
  fi
  runuser -u postgres -- psql -v ON_ERROR_STOP=1 -d argus -c 'REVOKE ALL ON DATABASE argus FROM PUBLIC' >/dev/null

  umask 077
  {
    printf 'ARGUS_DATABASE_URL=postgresql://argus:%s@127.0.0.1:5432/argus?sslmode=disable\n' "$db_password"
    printf 'ARGUS_ADMIN_USERNAME=admin\n'
    printf "ARGUS_ADMIN_PASSWORD_HASH='%s'\n" "$admin_hash"
    printf 'ARGUS_SESSION_SECRET=%s\n' "$session_secret"
    printf 'ARGUS_CA_CERT=/etc/argus/pki/issuing-ca.crt\n'
    printf 'ARGUS_CA_KEY=/etc/argus/pki/issuing-ca.key\n'
    printf 'ARGUS_CA_ROOT_CERT=/etc/argus/pki/root-ca.crt\n'
    printf 'ARGUS_ALLOWED_ORIGIN=https://sec.tri.local\n'
  } > /etc/argus/argus.env
  chmod 0600 /etc/argus/argus.env
  unset db_password session_secret admin_password admin_hash
fi

install -m 0644 "$bundle/argus-server.service" /etc/systemd/system/argus-server.service
install -m 0644 "$bundle/nginx-argus.conf" /etc/nginx/conf.d/argus.conf

if command -v restorecon >/dev/null 2>&1; then
  restorecon -RF /var/www/argus /opt/argus /etc/argus /etc/nginx/conf.d/argus.conf /etc/systemd/system/argus-server.service /usr/local/bin/argus-agent /etc/systemd/system/argus-agent.service || true
fi

nginx -t
systemctl daemon-reload
systemctl enable --now argus-server.service
systemctl reload nginx

if firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port=8443/tcp >/dev/null
  firewall-cmd --reload >/dev/null
fi

echo "Argus pilot installed. Sign in with the local admin credentials supplied during installation."
