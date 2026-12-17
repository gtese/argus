ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS role text NOT NULL DEFAULT 'agent';

DO $$
BEGIN
    ALTER TABLE devices
        ADD CONSTRAINT devices_role_check CHECK (role IN ('agent', 'gateway'));
EXCEPTION
    WHEN duplicate_object THEN NULL;
END
$$;

ALTER TABLE enrollment_tokens
    ADD COLUMN IF NOT EXISTS role text NOT NULL DEFAULT 'agent';

DO $$
BEGIN
    ALTER TABLE enrollment_tokens
        ADD CONSTRAINT enrollment_tokens_role_check CHECK (role IN ('agent', 'gateway'));
EXCEPTION
    WHEN duplicate_object THEN NULL;
END
$$;
