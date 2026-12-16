ALTER TABLE saved_credentials
    ADD COLUMN IF NOT EXISTS reuse_allowed boolean NOT NULL DEFAULT false;

CREATE INDEX IF NOT EXISTS events_security_relevance_pending_idx
    ON events (collected_at, event_id)
    WHERE security_relevance IN ('unknown', '');
