CREATE TABLE IF NOT EXISTS fingerprint_bundles (
    id uuid PRIMARY KEY,
    version text NOT NULL UNIQUE,
    key_id text NOT NULL,
    algorithm text NOT NULL,
    issued_at timestamptz NOT NULL,
    digests jsonb NOT NULL,
    digest_count integer NOT NULL CHECK (digest_count > 0),
    payload_sha256 text NOT NULL,
    signature text NOT NULL,
    imported_by text NOT NULL,
    imported_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS fingerprint_bundles_imported_idx
    ON fingerprint_bundles(imported_at DESC);

CREATE TABLE IF NOT EXISTS archive_segments (
    id uuid PRIMARY KEY,
    file_name text NOT NULL UNIQUE,
    first_collected_at timestamptz NOT NULL,
    last_collected_at timestamptz NOT NULL,
    event_count bigint NOT NULL CHECK (event_count > 0),
    plain_sha256 text NOT NULL,
    cipher_sha256 text NOT NULL,
    prev_chain_hash text NOT NULL,
    chain_hash text NOT NULL,
    signature text NOT NULL,
    format_version integer NOT NULL,
    created_at timestamptz NOT NULL,
    verified_at timestamptz,
    purged_at timestamptz
);
CREATE INDEX IF NOT EXISTS archive_segments_time_idx
    ON archive_segments(last_collected_at, created_at);

CREATE TABLE IF NOT EXISTS archive_runs (
    id bigserial PRIMARY KEY,
    started_at timestamptz NOT NULL,
    finished_at timestamptz,
    dry_run boolean NOT NULL DEFAULT false,
    status text NOT NULL,
    segments_created integer NOT NULL DEFAULT 0,
    events_archived bigint NOT NULL DEFAULT 0,
    segments_purged integer NOT NULL DEFAULT 0,
    error text NOT NULL DEFAULT '',
    details jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS archive_runs_started_idx ON archive_runs(started_at DESC);
