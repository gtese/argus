ALTER TABLE sessions ADD COLUMN IF NOT EXISTS subject text NOT NULL DEFAULT '';

ALTER TABLE enrollment_tokens
    DROP CONSTRAINT IF EXISTS enrollment_tokens_created_by_fkey;

ALTER TABLE alerts
    ALTER COLUMN last_event_id DROP NOT NULL;
ALTER TABLE alerts
    DROP CONSTRAINT IF EXISTS alerts_last_event_id_fkey;
ALTER TABLE alerts
    ADD CONSTRAINT alerts_last_event_id_fkey
    FOREIGN KEY (last_event_id) REFERENCES events(event_id) ON DELETE SET NULL;
