package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func (s *Postgres) ListUserWhitelist(ctx context.Context) ([]UserWhitelistEntry, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, username, label, reason, enabled, created_by, created_at
		FROM user_whitelist ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]UserWhitelistEntry, 0)
	for rows.Next() {
		var entry UserWhitelistEntry
		if err := rows.Scan(&entry.ID, &entry.Username, &entry.Label, &entry.Reason,
			&entry.Enabled, &entry.CreatedBy, &entry.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, rows.Err()
}

func (s *Postgres) CreateUserWhitelist(ctx context.Context, entry UserWhitelistEntry) (UserWhitelistEntry, error) {
	entry, err := validateUserWhitelistEntry(entry)
	if err != nil {
		return UserWhitelistEntry{}, err
	}
	if entry.ID == "" {
		id, idErr := newUUID()
		if idErr != nil {
			return UserWhitelistEntry{}, idErr
		}
		entry.ID = id
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO user_whitelist(id, username, label, reason, enabled, created_by, created_at)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7)`,
		entry.ID, entry.Username, entry.Label, entry.Reason, entry.Enabled,
		entry.CreatedBy, entry.CreatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return UserWhitelistEntry{}, ErrConflict
		}
		return UserWhitelistEntry{}, fmt.Errorf("create user whitelist entry: %w", err)
	}
	return entry, nil
}

func (s *Postgres) DeleteUserWhitelist(
	ctx context.Context, id, actor, reason string, now time.Time,
) (UserWhitelistDeleteResult, error) {
	reason, err := normalizeUserWhitelistDeleteReason(reason)
	if err != nil {
		return UserWhitelistDeleteResult{}, err
	}
	var result UserWhitelistDeleteResult
	err = s.pool.QueryRow(ctx, `
		DELETE FROM user_whitelist WHERE id=$1::uuid
		RETURNING id::text, username, label, reason, enabled, created_by, created_at`, id).
		Scan(&result.Entry.ID, &result.Entry.Username, &result.Entry.Label,
			&result.Entry.Reason, &result.Entry.Enabled, &result.Entry.CreatedBy,
			&result.Entry.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return UserWhitelistDeleteResult{}, ErrNotFound
	}
	if err != nil {
		return UserWhitelistDeleteResult{}, err
	}
	result.DeleteReason = reason
	_ = actor
	_ = now
	return result, nil
}
