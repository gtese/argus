CREATE TABLE IF NOT EXISTS schema_migrations (
    version integer PRIMARY KEY,
    applied_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS local_admins (
    username text PRIMARY KEY,
    password_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash text PRIMARY KEY,
    username text NOT NULL REFERENCES local_admins(username) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS devices (
    id uuid PRIMARY KEY,
    hostname text NOT NULL,
    ip inet NOT NULL,
    agent_version text NOT NULL,
    public_key_pem text NOT NULL,
    certificate_fingerprint text NOT NULL,
    enrolled_at timestamptz NOT NULL,
    last_seen_at timestamptz
);

CREATE TABLE IF NOT EXISTS enrollment_tokens (
    token_hash text PRIMARY KEY,
    label text NOT NULL DEFAULT '',
    created_by text NOT NULL REFERENCES local_admins(username),
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    device_id uuid REFERENCES devices(id),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS event_batches (
    batch_id text PRIMARY KEY,
    device_id uuid NOT NULL REFERENCES devices(id),
    batch_hash text NOT NULL,
    prev_chain_hash text NOT NULL,
    signature text NOT NULL,
    received_at timestamptz NOT NULL,
    event_count integer NOT NULL
);

CREATE TABLE IF NOT EXISTS device_chain_state (
    device_id uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    last_hash text NOT NULL,
    last_sequence bigint NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    event_id uuid PRIMARY KEY,
    device_id uuid NOT NULL REFERENCES devices(id),
    batch_id text NOT NULL REFERENCES event_batches(batch_id),
    sequence bigint NOT NULL,
    kind text NOT NULL,
    collected_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL,
    hostname text NOT NULL,
    host_ip inet NOT NULL,
    clock_trust text NOT NULL,
    event_json jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS events_device_time_idx ON events(device_id, collected_at DESC);
CREATE INDEX IF NOT EXISTS events_kind_time_idx ON events(kind, collected_at DESC);

CREATE TABLE IF NOT EXISTS admin_audit (
    id bigserial PRIMARY KEY,
    actor text NOT NULL,
    action text NOT NULL,
    target text NOT NULL DEFAULT '',
    result text NOT NULL,
    occurred_at timestamptz NOT NULL,
    details jsonb NOT NULL DEFAULT '{}'::jsonb
);
