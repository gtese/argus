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

CREATE TABLE IF NOT EXISTS gateway_batches (
    batch_id text PRIMARY KEY,
    gateway_id uuid NOT NULL REFERENCES devices(id),
    batch_hash text NOT NULL,
    prev_chain_hash text NOT NULL,
    signature text NOT NULL,
    received_at timestamptz NOT NULL,
    summary_count integer NOT NULL CHECK (summary_count BETWEEN 1 AND 512)
);

CREATE TABLE IF NOT EXISTS gateway_chain_state (
    gateway_id uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    last_hash text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS gateway_summaries (
    summary_id uuid PRIMARY KEY,
    gateway_id uuid NOT NULL REFERENCES devices(id),
    batch_id text NOT NULL REFERENCES gateway_batches(batch_id),
    collected_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL,
    source_ip inet NOT NULL,
    source_port integer,
    destination_ip inet,
    destination_domain text,
    destination_port integer NOT NULL CHECK (destination_port BETWEEN 1 AND 65535),
    protocol text NOT NULL CHECK (protocol IN ('http', 'https', 'tcp', 'udp')),
    action text NOT NULL CHECK (action IN ('allowed', 'blocked')),
    policy_label text NOT NULL DEFAULT '',
    duration_ms bigint CHECK (duration_ms IS NULL OR duration_ms >= 0),
    response_bytes bigint CHECK (response_bytes IS NULL OR response_bytes >= 0),
    source_device_id uuid REFERENCES devices(id) ON DELETE SET NULL,
    source_hostname text NOT NULL DEFAULT '',
    correlation_state text NOT NULL CHECK (correlation_state IN ('matched', 'unmatched', 'ambiguous')),
    content_visibility text NOT NULL DEFAULT 'unknown' CHECK (content_visibility = 'unknown'),
    CHECK (destination_ip IS NOT NULL OR destination_domain IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS gateway_summaries_time_idx
    ON gateway_summaries (collected_at DESC, summary_id DESC);
CREATE INDEX IF NOT EXISTS gateway_summaries_gateway_time_idx
    ON gateway_summaries (gateway_id, collected_at DESC);
CREATE INDEX IF NOT EXISTS gateway_summaries_source_device_time_idx
    ON gateway_summaries (source_device_id, collected_at DESC)
    WHERE source_device_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS gateway_summaries_correlation_time_idx
    ON gateway_summaries (correlation_state, collected_at DESC);
CREATE INDEX IF NOT EXISTS gateway_summaries_domain_time_idx
    ON gateway_summaries (destination_domain, collected_at DESC)
    WHERE destination_domain IS NOT NULL;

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
