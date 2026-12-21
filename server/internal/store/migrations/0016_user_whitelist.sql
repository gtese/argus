CREATE TABLE IF NOT EXISTS user_whitelist (
    id uuid PRIMARY KEY,
    username text NOT NULL,
    label text NOT NULL DEFAULT '',
    reason text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS user_whitelist_username_lower_idx
    ON user_whitelist (lower(username));
