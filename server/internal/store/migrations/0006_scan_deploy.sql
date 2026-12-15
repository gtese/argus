CREATE TABLE IF NOT EXISTS scan_runs (
  id uuid PRIMARY KEY,
  scope_cidr cidr NOT NULL,
  status text NOT NULL,
  requested_by text NOT NULL,
  total_hosts integer NOT NULL DEFAULT 0,
  completed integer NOT NULL DEFAULT 0,
  hosts_up integer NOT NULL DEFAULT 0,
  error text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL,
  started_at timestamptz,
  finished_at timestamptz
);

CREATE TABLE IF NOT EXISTS scan_hosts (
  run_id uuid NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
  address inet NOT NULL,
  reachable boolean NOT NULL,
  open_ports integer[] NOT NULL DEFAULT '{}',
  ssh_open boolean NOT NULL,
  ssh_key_algorithm text NOT NULL DEFAULT '',
  ssh_key_fingerprint text NOT NULL DEFAULT '',
  ssh_key_public text NOT NULL DEFAULT '',
  observed_at timestamptz NOT NULL,
  PRIMARY KEY (run_id, address)
);
CREATE INDEX IF NOT EXISTS scan_hosts_address_idx ON scan_hosts(address, observed_at DESC);

CREATE TABLE IF NOT EXISTS saved_credentials (
  id uuid PRIMARY KEY,
  label text NOT NULL,
  host inet NOT NULL,
  port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
  username text NOT NULL,
  auth_type text NOT NULL,
  sudo_mode text NOT NULL,
  secret_ciphertext bytea NOT NULL,
  secret_nonce bytea NOT NULL,
  sudo_ciphertext bytea,
  sudo_nonce bytea,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL,
  rotated_at timestamptz,
  last_used_at timestamptz
);

CREATE TABLE IF NOT EXISTS deployment_jobs (
  id uuid PRIMARY KEY,
  host inet NOT NULL,
  port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
  username text NOT NULL,
  auth_type text NOT NULL,
  sudo_mode text NOT NULL,
  expected_host_key_fp text NOT NULL,
  saved_credential_id uuid REFERENCES saved_credentials(id) ON DELETE SET NULL,
  status text NOT NULL,
  phase text NOT NULL,
  device_id uuid,
  error text NOT NULL DEFAULT '',
  created_by text NOT NULL,
  created_at timestamptz NOT NULL,
  started_at timestamptz,
  finished_at timestamptz
);
CREATE INDEX IF NOT EXISTS deployment_jobs_created_idx ON deployment_jobs(created_at DESC);
