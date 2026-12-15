ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS update_state text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS previous_version text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS update_target_version text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS rollback_count integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS update_error text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS last_release_check_at timestamptz;
