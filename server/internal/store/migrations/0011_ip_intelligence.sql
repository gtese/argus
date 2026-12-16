CREATE TABLE IF NOT EXISTS ip_intelligence (
    ip inet PRIMARY KEY,
    status text NOT NULL CHECK (status IN ('resolved', 'not_found', 'failed')),
    country_code text NOT NULL DEFAULT '',
    country text NOT NULL DEFAULT '',
    region text NOT NULL DEFAULT '',
    city text NOT NULL DEFAULT '',
    timezone text NOT NULL DEFAULT '',
    asn bigint NOT NULL DEFAULT 0 CHECK (asn BETWEEN 0 AND 4294967295),
    as_org text NOT NULL DEFAULT '',
    isp text NOT NULL DEFAULT '',
    provider text NOT NULL DEFAULT '',
    queried_at timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS ip_intelligence_queried_idx
    ON ip_intelligence (queried_at DESC);
