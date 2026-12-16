CREATE TABLE IF NOT EXISTS device_inventory (
    device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN (
        'client.heartbeat',
        'inventory.sudo',
        'inventory.firewall',
        'inventory.patch'
    )),
    attributes jsonb NOT NULL DEFAULT '{}'::jsonb,
    collected_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL,
    PRIMARY KEY (device_id, kind)
);

CREATE INDEX IF NOT EXISTS device_inventory_collected_idx
    ON device_inventory (collected_at DESC);
