ALTER TABLE sessions DROP CONSTRAINT IF EXISTS sessions_username_fkey;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS auth_method text NOT NULL DEFAULT 'local';
ALTER TABLE events ADD COLUMN IF NOT EXISTS classification text NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS destination_rules (
    id uuid PRIMARY KEY,
    rule_type text NOT NULL CHECK (rule_type IN ('ip', 'cidr', 'domain')),
    value text NOT NULL,
    label text NOT NULL DEFAULT '',
    reason text NOT NULL,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL,
    UNIQUE (rule_type, value)
);

CREATE TABLE IF NOT EXISTS alerts (
    id uuid PRIMARY KEY,
    dedupe_key text NOT NULL,
    kind text NOT NULL,
    severity text NOT NULL,
    status text NOT NULL CHECK (status IN ('open', 'acknowledged', 'closed')),
    title text NOT NULL,
    message text NOT NULL,
    device_id uuid NOT NULL REFERENCES devices(id),
    actor text NOT NULL DEFAULT '',
    process text NOT NULL DEFAULT '',
    destination_ip inet NOT NULL,
    destination_domain text NOT NULL DEFAULT '',
    first_seen_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    occurrence_count bigint NOT NULL DEFAULT 1,
    last_event_id uuid NOT NULL REFERENCES events(event_id),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS alerts_dedupe_idx ON alerts(dedupe_key, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS alerts_status_time_idx ON alerts(status, last_seen_at DESC);

CREATE TABLE IF NOT EXISTS alert_transitions (
    id bigserial PRIMARY KEY,
    alert_id uuid NOT NULL REFERENCES alerts(id),
    from_status text NOT NULL,
    to_status text NOT NULL,
    actor text NOT NULL,
    reason text NOT NULL DEFAULT '',
    occurred_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS alert_transitions_alert_idx ON alert_transitions(alert_id, occurred_at);
