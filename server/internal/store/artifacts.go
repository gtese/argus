package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type FingerprintBundle struct {
	ID            string    `json:"id"`
	Version       string    `json:"version"`
	KeyID         string    `json:"key_id"`
	Algorithm     string    `json:"algorithm"`
	IssuedAt      time.Time `json:"issued_at"`
	Digests       []string  `json:"digests,omitempty"`
	DigestCount   int       `json:"digest_count"`
	PayloadSHA256 string    `json:"payload_sha256"`
	Signature     string    `json:"signature"`
	ImportedBy    string    `json:"imported_by"`
	ImportedAt    time.Time `json:"imported_at"`
}

type ArchivedEvent struct {
	EventID        string          `json:"event_id"`
	DeviceID       string          `json:"device_id"`
	BatchID        string          `json:"batch_id"`
	Sequence       int64           `json:"sequence"`
	Kind           string          `json:"kind"`
	CollectedAt    time.Time       `json:"collected_at"`
	ReceivedAt     time.Time       `json:"received_at"`
	Classification string          `json:"classification,omitempty"`
	EventJSON      json.RawMessage `json:"event"`
}

type ArchiveSegment struct {
	ID               string     `json:"id"`
	FileName         string     `json:"file_name"`
	FirstCollectedAt time.Time  `json:"first_collected_at"`
	LastCollectedAt  time.Time  `json:"last_collected_at"`
	EventCount       int64      `json:"event_count"`
	PlainSHA256      string     `json:"plain_sha256"`
	CipherSHA256     string     `json:"cipher_sha256"`
	PrevChainHash    string     `json:"prev_chain_hash"`
	ChainHash        string     `json:"chain_hash"`
	Signature        string     `json:"signature"`
	FormatVersion    int        `json:"format_version"`
	CreatedAt        time.Time  `json:"created_at"`
	VerifiedAt       *time.Time `json:"verified_at,omitempty"`
	PurgedAt         *time.Time `json:"purged_at,omitempty"`
}

type ArchiveRun struct {
	ID             int64          `json:"id"`
	StartedAt      time.Time      `json:"started_at"`
	FinishedAt     *time.Time     `json:"finished_at,omitempty"`
	DryRun         bool           `json:"dry_run"`
	Status         string         `json:"status"`
	Segments       int            `json:"segments_created"`
	EventsArchived int64          `json:"events_archived"`
	SegmentsPurged int            `json:"segments_purged"`
	Error          string         `json:"error,omitempty"`
	Details        map[string]any `json:"details,omitempty"`
}

type ArchiveMetrics struct {
	OnlineEvents       int64       `json:"online_events"`
	OldestOnline       *time.Time  `json:"oldest_online,omitempty"`
	NewestOnline       *time.Time  `json:"newest_online,omitempty"`
	Segments           int64       `json:"segments"`
	ArchivedEvents     int64       `json:"archived_events"`
	UnverifiedSegments int64       `json:"unverified_segments"`
	PurgedSegments     int64       `json:"purged_segments"`
	LastRun            *ArchiveRun `json:"last_run,omitempty"`
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

type FingerprintStore interface {
	SaveFingerprintBundle(context.Context, FingerprintBundle) error
	ListFingerprintBundles(context.Context, int) ([]FingerprintBundle, error)
	CurrentFingerprintBundle(context.Context) (FingerprintBundle, error)
}

type ArchiveStore interface {
	ArchiveCandidates(context.Context, time.Time, int) ([]ArchivedEvent, error)
	CountArchiveCandidates(context.Context, time.Time) (int64, error)
	LastArchiveChainHash(context.Context) (string, error)
	CommitArchive(context.Context, ArchiveSegment, []ArchivedEvent) error
	ListArchiveSegments(context.Context, int) ([]ArchiveSegment, error)
	ListUnverifiedArchiveSegments(context.Context, int) ([]ArchiveSegment, error)
	GetArchiveSegment(context.Context, string) (ArchiveSegment, error)
	MarkArchiveVerified(context.Context, string, time.Time) error
	ArchiveSegmentsToPurge(context.Context, time.Time, int) ([]ArchiveSegment, error)
	MarkArchiveSegmentsPurged(context.Context, []string, time.Time) error
	ArchiveMetrics(context.Context) (ArchiveMetrics, error)
	SaveArchiveRun(context.Context, ArchiveRun) (int64, error)
}

func (s *Postgres) SaveFingerprintBundle(ctx context.Context, bundle FingerprintBundle) error {
	digests, err := json.Marshal(bundle.Digests)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO fingerprint_bundles(
			id, version, key_id, algorithm, issued_at, digests, digest_count,
			payload_sha256, signature, imported_by, imported_at
		) VALUES ($1::uuid, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11)`,
		bundle.ID, bundle.Version, bundle.KeyID, bundle.Algorithm, bundle.IssuedAt,
		string(digests), bundle.DigestCount, bundle.PayloadSHA256, bundle.Signature,
		bundle.ImportedBy, bundle.ImportedAt)
	if err != nil && isUniqueViolation(err) {
		return ErrConflict
	}
	return err
}

func (s *Postgres) ListFingerprintBundles(ctx context.Context, limit int) ([]FingerprintBundle, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, version, key_id, algorithm, issued_at, digests, digest_count,
		       payload_sha256, signature, imported_by, imported_at
		FROM fingerprint_bundles ORDER BY issued_at DESC, version DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]FingerprintBundle, 0, limit)
	for rows.Next() {
		bundle, err := scanFingerprintBundle(rows)
		if err != nil {
			return nil, err
		}
		bundle.Digests = nil
		out = append(out, bundle)
	}
	return out, rows.Err()
}

func (s *Postgres) CurrentFingerprintBundle(ctx context.Context) (FingerprintBundle, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id::text, version, key_id, algorithm, issued_at, digests, digest_count,
		       payload_sha256, signature, imported_by, imported_at
		FROM fingerprint_bundles ORDER BY issued_at DESC, version DESC LIMIT 1`)
	bundle, err := scanFingerprintBundle(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return FingerprintBundle{}, ErrNotFound
	}
	return bundle, err
}

type rowScanner interface {
	Scan(...any) error
}

func scanFingerprintBundle(row rowScanner) (FingerprintBundle, error) {
	var bundle FingerprintBundle
	var raw []byte
	err := row.Scan(
		&bundle.ID, &bundle.Version, &bundle.KeyID, &bundle.Algorithm,
		&bundle.IssuedAt, &raw, &bundle.DigestCount, &bundle.PayloadSHA256,
		&bundle.Signature, &bundle.ImportedBy, &bundle.ImportedAt,
	)
	if err != nil {
		return FingerprintBundle{}, err
	}
	if err := json.Unmarshal(raw, &bundle.Digests); err != nil {
		return FingerprintBundle{}, err
	}
	return bundle, nil
}

func (s *Postgres) ArchiveCandidates(ctx context.Context, cutoff time.Time, limit int) ([]ArchivedEvent, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT event_id::text, device_id::text, batch_id, sequence, kind,
		       collected_at, received_at, classification, event_json
		FROM events WHERE collected_at < $1
		ORDER BY collected_at, event_id LIMIT $2`, cutoff, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ArchivedEvent, 0, limit)
	for rows.Next() {
		var event ArchivedEvent
		if err := rows.Scan(
			&event.EventID, &event.DeviceID, &event.BatchID, &event.Sequence,
			&event.Kind, &event.CollectedAt, &event.ReceivedAt,
			&event.Classification, &event.EventJSON,
		); err != nil {
			return nil, err
		}
		event.EventJSON = append(json.RawMessage(nil), event.EventJSON...)
		out = append(out, event)
	}
	return out, rows.Err()
}

func (s *Postgres) CountArchiveCandidates(ctx context.Context, cutoff time.Time) (int64, error) {
	var count int64
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE collected_at < $1`, cutoff).Scan(&count)
	return count, err
}

func (s *Postgres) LastArchiveChainHash(ctx context.Context) (string, error) {
	var hash string
	err := s.pool.QueryRow(ctx, `
		SELECT chain_hash FROM archive_segments
		ORDER BY created_at DESC, id DESC LIMIT 1`).Scan(&hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return hash, err
}

func (s *Postgres) CommitArchive(ctx context.Context, segment ArchiveSegment, events []ArchivedEvent) error {
	if len(events) == 0 || segment.EventCount != int64(len(events)) {
		return fmt.Errorf("archive event count mismatch")
	}
	ids := make([]string, 0, len(events))
	for _, event := range events {
		ids = append(ids, event.EventID)
	}
	idsJSON, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('argus-archive'))`); err != nil {
		return err
	}
	var existing int
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FROM events
		WHERE event_id IN (SELECT jsonb_array_elements_text($1::jsonb)::uuid)`, string(idsJSON)).
		Scan(&existing); err != nil {
		return err
	}
	if existing != len(events) {
		return ErrConflict
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO archive_segments(
			id, file_name, first_collected_at, last_collected_at, event_count,
			plain_sha256, cipher_sha256, prev_chain_hash, chain_hash, signature,
			format_version, created_at
		) VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
		segment.ID, segment.FileName, segment.FirstCollectedAt, segment.LastCollectedAt,
		segment.EventCount, segment.PlainSHA256, segment.CipherSHA256,
		segment.PrevChainHash, segment.ChainHash, segment.Signature,
		segment.FormatVersion, segment.CreatedAt); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `
		DELETE FROM events
		WHERE event_id IN (SELECT jsonb_array_elements_text($1::jsonb)::uuid)`, string(idsJSON))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(events)) {
		return ErrConflict
	}
	details, _ := json.Marshal(map[string]any{
		"segment_id": segment.ID, "file_name": segment.FileName,
		"event_count": segment.EventCount, "cipher_sha256": segment.CipherSHA256,
	})
	if _, err := tx.Exec(ctx, `
		INSERT INTO admin_audit(actor, action, target, result, occurred_at, details)
		VALUES ('archive-worker', 'archive.commit', $1, 'allowed', $2, $3::jsonb)`,
		segment.ID, segment.CreatedAt, string(details)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Postgres) ListArchiveSegments(ctx context.Context, limit int) ([]ArchiveSegment, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, file_name, first_collected_at, last_collected_at, event_count,
		       plain_sha256, cipher_sha256, prev_chain_hash, chain_hash, signature,
		       format_version, created_at, verified_at, purged_at
		FROM archive_segments ORDER BY created_at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ArchiveSegment, 0, limit)
	for rows.Next() {
		segment, err := scanArchiveSegment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, segment)
	}
	return out, rows.Err()
}

func (s *Postgres) ListUnverifiedArchiveSegments(ctx context.Context, limit int) ([]ArchiveSegment, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, file_name, first_collected_at, last_collected_at, event_count,
		       plain_sha256, cipher_sha256, prev_chain_hash, chain_hash, signature,
		       format_version, created_at, verified_at, purged_at
		FROM archive_segments
		WHERE verified_at IS NULL AND purged_at IS NULL
		ORDER BY created_at, id LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ArchiveSegment, 0, limit)
	for rows.Next() {
		segment, err := scanArchiveSegment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, segment)
	}
	return out, rows.Err()
}

func (s *Postgres) GetArchiveSegment(ctx context.Context, id string) (ArchiveSegment, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id::text, file_name, first_collected_at, last_collected_at, event_count,
		       plain_sha256, cipher_sha256, prev_chain_hash, chain_hash, signature,
		       format_version, created_at, verified_at, purged_at
		FROM archive_segments WHERE id=$1::uuid`, id)
	segment, err := scanArchiveSegment(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return ArchiveSegment{}, ErrNotFound
	}
	return segment, err
}

func scanArchiveSegment(row rowScanner) (ArchiveSegment, error) {
	var segment ArchiveSegment
	err := row.Scan(
		&segment.ID, &segment.FileName, &segment.FirstCollectedAt, &segment.LastCollectedAt,
		&segment.EventCount, &segment.PlainSHA256, &segment.CipherSHA256,
		&segment.PrevChainHash, &segment.ChainHash, &segment.Signature,
		&segment.FormatVersion, &segment.CreatedAt, &segment.VerifiedAt, &segment.PurgedAt,
	)
	return segment, err
}

func (s *Postgres) MarkArchiveVerified(ctx context.Context, id string, now time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `
		UPDATE archive_segments SET verified_at=$2
		WHERE id=$1::uuid AND purged_at IS NULL`, id, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO admin_audit(actor, action, target, result, occurred_at, details)
		VALUES ('archive-system', 'archive.verify.auto', $1, 'allowed', $2, '{}'::jsonb)`,
		id, now); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Postgres) ArchiveSegmentsToPurge(ctx context.Context, before time.Time, limit int) ([]ArchiveSegment, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, file_name, first_collected_at, last_collected_at, event_count,
		       plain_sha256, cipher_sha256, prev_chain_hash, chain_hash, signature,
		       format_version, created_at, verified_at, purged_at
		FROM archive_segments
		WHERE purged_at IS NULL AND last_collected_at < $1
		ORDER BY last_collected_at, id LIMIT $2`, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ArchiveSegment
	for rows.Next() {
		segment, err := scanArchiveSegment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, segment)
	}
	return out, rows.Err()
}

func (s *Postgres) MarkArchiveSegmentsPurged(ctx context.Context, ids []string, now time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	raw, _ := json.Marshal(ids)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `
		UPDATE archive_segments SET purged_at=$2
		WHERE id IN (SELECT jsonb_array_elements_text($1::jsonb)::uuid)
		  AND purged_at IS NULL`, string(raw), now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(ids)) {
		return ErrConflict
	}
	details, _ := json.Marshal(map[string]any{"segment_ids": ids, "count": len(ids)})
	if _, err := tx.Exec(ctx, `
		INSERT INTO admin_audit(actor, action, target, result, occurred_at, details)
		VALUES ('archive-worker', 'archive.purge', 'retention-window', 'allowed', $1, $2::jsonb)`,
		now, string(details)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Postgres) ArchiveMetrics(ctx context.Context) (ArchiveMetrics, error) {
	var metrics ArchiveMetrics
	err := s.pool.QueryRow(ctx, `
		SELECT count(*)::bigint, min(collected_at), max(collected_at) FROM events`).
		Scan(&metrics.OnlineEvents, &metrics.OldestOnline, &metrics.NewestOnline)
	if err != nil {
		return metrics, err
	}
	err = s.pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE purged_at IS NULL)::bigint,
		       COALESCE(sum(event_count) FILTER (WHERE purged_at IS NULL), 0)::bigint,
		       count(*) FILTER (WHERE purged_at IS NULL AND verified_at IS NULL)::bigint,
		       count(*) FILTER (WHERE purged_at IS NOT NULL)::bigint
		FROM archive_segments`).
		Scan(&metrics.Segments, &metrics.ArchivedEvents, &metrics.UnverifiedSegments, &metrics.PurgedSegments)
	if err != nil {
		return metrics, err
	}
	var run ArchiveRun
	var details []byte
	err = s.pool.QueryRow(ctx, `
		SELECT id, started_at, finished_at, dry_run, status, segments_created,
		       events_archived, segments_purged, error, details
		FROM archive_runs ORDER BY started_at DESC, id DESC LIMIT 1`).
		Scan(&run.ID, &run.StartedAt, &run.FinishedAt, &run.DryRun, &run.Status,
			&run.Segments, &run.EventsArchived, &run.SegmentsPurged, &run.Error, &details)
	if err == nil {
		_ = json.Unmarshal(details, &run.Details)
		metrics.LastRun = &run
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return metrics, err
	}
	return metrics, nil
}

func (s *Postgres) SaveArchiveRun(ctx context.Context, run ArchiveRun) (int64, error) {
	details, err := json.Marshal(run.Details)
	if err != nil {
		return 0, err
	}
	var id int64
	err = s.pool.QueryRow(ctx, `
		INSERT INTO archive_runs(
			started_at, finished_at, dry_run, status, segments_created,
			events_archived, segments_purged, error, details
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb)
		RETURNING id`,
		run.StartedAt, run.FinishedAt, run.DryRun, run.Status, run.Segments,
		run.EventsArchived, run.SegmentsPurged, run.Error, string(details)).Scan(&id)
	return id, err
}
