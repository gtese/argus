package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func (s *Postgres) ListProcessWhitelist(ctx context.Context) ([]ProcessWhitelistEntry, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, executable, label, reason, enabled, created_by, created_at
		FROM process_whitelist ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ProcessWhitelistEntry, 0)
	for rows.Next() {
		var entry ProcessWhitelistEntry
		if err := rows.Scan(&entry.ID, &entry.Executable, &entry.Label, &entry.Reason,
			&entry.Enabled, &entry.CreatedBy, &entry.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, rows.Err()
}

func (s *Postgres) CreateProcessWhitelist(ctx context.Context, entry ProcessWhitelistEntry) (ProcessWhitelistEntry, error) {
	entry, err := validateProcessWhitelistEntry(entry)
	if err != nil {
		return ProcessWhitelistEntry{}, err
	}
	if entry.ID == "" {
		id, idErr := newUUID()
		if idErr != nil {
			return ProcessWhitelistEntry{}, idErr
		}
		entry.ID = id
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO process_whitelist(id, executable, label, reason, enabled, created_by, created_at)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7)`,
		entry.ID, entry.Executable, entry.Label, entry.Reason, entry.Enabled,
		entry.CreatedBy, entry.CreatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ProcessWhitelistEntry{}, ErrConflict
		}
		return ProcessWhitelistEntry{}, fmt.Errorf("create process whitelist entry: %w", err)
	}
	return entry, nil
}

func (s *Postgres) DeleteProcessWhitelist(
	ctx context.Context, id, actor, reason string, now time.Time,
) (ProcessWhitelistDeleteResult, error) {
	reason, err := normalizeProcessWhitelistDeleteReason(reason)
	if err != nil {
		return ProcessWhitelistDeleteResult{}, err
	}
	var result ProcessWhitelistDeleteResult
	err = s.pool.QueryRow(ctx, `
		DELETE FROM process_whitelist WHERE id=$1::uuid
		RETURNING id::text, executable, label, reason, enabled, created_by, created_at`, id).
		Scan(&result.Entry.ID, &result.Entry.Executable, &result.Entry.Label,
			&result.Entry.Reason, &result.Entry.Enabled, &result.Entry.CreatedBy,
			&result.Entry.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ProcessWhitelistDeleteResult{}, ErrNotFound
	}
	if err != nil {
		return ProcessWhitelistDeleteResult{}, err
	}
	result.DeleteReason = reason
	_ = actor
	_ = now
	return result, nil
}
