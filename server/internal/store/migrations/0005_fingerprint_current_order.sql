DROP INDEX IF EXISTS fingerprint_bundles_imported_idx;
CREATE INDEX IF NOT EXISTS fingerprint_bundles_issued_idx
    ON fingerprint_bundles(issued_at DESC, version DESC);
