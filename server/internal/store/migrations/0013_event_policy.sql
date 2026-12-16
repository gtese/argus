ALTER TABLE events
    ADD COLUMN IF NOT EXISTS event_origin text NOT NULL DEFAULT 'unknown',
    ADD COLUMN IF NOT EXISTS actor_type text NOT NULL DEFAULT 'unknown',
    ADD COLUMN IF NOT EXISTS security_relevance text NOT NULL DEFAULT 'unknown';

CREATE INDEX IF NOT EXISTS events_security_relevance_idx
    ON events (device_id, security_relevance, collected_at DESC, event_id DESC);
