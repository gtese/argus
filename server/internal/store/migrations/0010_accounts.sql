CREATE TABLE IF NOT EXISTS accounts (
    device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    uid bigint NOT NULL CHECK (uid BETWEEN 0 AND 4294967295),
    username text NOT NULL,
    account_source text NOT NULL CHECK (account_source IN ('local', 'ad', 'nss', 'unknown')),
    first_seen_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    CHECK (last_seen_at >= first_seen_at),
    PRIMARY KEY (device_id, uid)
);

CREATE INDEX IF NOT EXISTS accounts_source_idx
    ON accounts (account_source, username);

CREATE INDEX IF NOT EXISTS accounts_last_seen_idx
    ON accounts (last_seen_at DESC);
