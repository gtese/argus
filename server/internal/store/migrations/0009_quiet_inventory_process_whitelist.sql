ALTER TABLE events ADD COLUMN IF NOT EXISTS internal_only boolean NOT NULL DEFAULT false;

UPDATE events SET internal_only = true
WHERE kind = 'client.heartbeat' AND internal_only = false;

CREATE INDEX IF NOT EXISTS events_audit_visible_idx
    ON events (device_id, collected_at DESC, event_id DESC)
    WHERE internal_only = false;

CREATE INDEX IF NOT EXISTS events_audit_visible_time_idx
    ON events (collected_at DESC, event_id DESC)
    WHERE internal_only = false;

CREATE TABLE IF NOT EXISTS process_whitelist (
    id uuid PRIMARY KEY,
    executable text NOT NULL UNIQUE,
    label text NOT NULL DEFAULT '',
    reason text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL
);

INSERT INTO process_whitelist(id, executable, label, reason, enabled, created_by, created_at)
VALUES (
    '00000000-0000-4000-8000-000000000001'::uuid,
    '/usr/sbin/chronyd',
    'Chrony time synchronization',
    'System time synchronization client; suppress low-risk external network alerts',
    true,
    'system',
    now()
)
ON CONFLICT (executable) DO NOTHING;
