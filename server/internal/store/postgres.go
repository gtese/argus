package store

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	v1 "github.com/gtese/argus/contracts/v1"
)

//go:embed migrations/*.sql
var migrations embed.FS

type Postgres struct {
	pool *pgxpool.Pool
}

func OpenPostgres(ctx context.Context, databaseURL string) (*Postgres, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("open postgres: %w", err)
	}
	s := &Postgres{pool: pool}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	if err := s.Migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

func (s *Postgres) Close() { s.pool.Close() }

func (s *Postgres) Migrate(ctx context.Context) error {
	sql, err := migrations.ReadFile("migrations/0001_init.sql")
	if err != nil {
		return fmt.Errorf("read migration: %w", err)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, string(sql)); err != nil {
		return fmt.Errorf("apply migration: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES (1) ON CONFLICT DO NOTHING`); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Postgres) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

func (s *Postgres) EnsureLocalAdmin(ctx context.Context, admin LocalAdmin) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO local_admins(username, password_hash) VALUES ($1, $2)
		ON CONFLICT (username) DO NOTHING`, admin.Username, admin.PasswordHash)
	if err != nil {
		return err
	}
	existing, err := s.GetLocalAdmin(ctx, admin.Username)
	if err != nil {
		return err
	}
	if existing.PasswordHash != admin.PasswordHash {
		return ErrBatchConflict
	}
	return nil
}

func (s *Postgres) GetLocalAdmin(ctx context.Context, username string) (LocalAdmin, error) {
	var admin LocalAdmin
	err := s.pool.QueryRow(ctx, `SELECT username, password_hash FROM local_admins WHERE username=$1`, username).
		Scan(&admin.Username, &admin.PasswordHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return LocalAdmin{}, ErrNotFound
	}
	return admin, err
}

func (s *Postgres) CreateSession(ctx context.Context, session Session) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO sessions(token_hash, username, expires_at) VALUES ($1, $2, $3)`,
		session.TokenHash, session.Username, session.ExpiresAt)
	return err
}

func (s *Postgres) GetSession(ctx context.Context, tokenHash string) (Session, error) {
	var session Session
	err := s.pool.QueryRow(ctx, `
		SELECT token_hash, username, expires_at FROM sessions
		WHERE token_hash=$1 AND expires_at > now()`, tokenHash).
		Scan(&session.TokenHash, &session.Username, &session.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	return session, err
}

func (s *Postgres) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE token_hash=$1`, tokenHash)
	return err
}

func (s *Postgres) DeleteExpiredSessions(ctx context.Context, now time.Time) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at <= $1`, now)
	return err
}

func (s *Postgres) CreateEnrollmentToken(ctx context.Context, token EnrollmentToken) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO enrollment_tokens(token_hash, label, created_by, expires_at)
		VALUES ($1, $2, $3, $4)`, token.TokenHash, token.Label, token.CreatedBy, token.ExpiresAt)
	return err
}

func (s *Postgres) EnrollDevice(ctx context.Context, tokenHash string, device Device, now time.Time) (Device, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Device{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `
		INSERT INTO devices(id, hostname, ip, agent_version, public_key_pem, certificate_fingerprint, enrolled_at)
		VALUES ($1::uuid, $2, $3::inet, $4, $5, $6, $7)`,
		device.ID, device.Hostname, device.IP, device.AgentVersion, device.PublicKeyPEM,
		device.CertificateFingerprint, device.EnrolledAt)
	if err != nil {
		return Device{}, err
	}
	tag, err := tx.Exec(ctx, `
		UPDATE enrollment_tokens SET used_at=$2, device_id=$3::uuid
		WHERE token_hash=$1 AND used_at IS NULL AND expires_at > $2`,
		tokenHash, now, device.ID)
	if err != nil {
		return Device{}, err
	}
	if tag.RowsAffected() != 1 {
		return Device{}, ErrTokenUnavailable
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO device_chain_state(device_id, last_hash, last_sequence)
		VALUES ($1::uuid, '', 0)`, device.ID); err != nil {
		return Device{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Device{}, err
	}
	return device, nil
}

func (s *Postgres) GetDevice(ctx context.Context, id string) (Device, error) {
	var d Device
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, hostname, host(ip), agent_version, public_key_pem,
		       certificate_fingerprint, enrolled_at, last_seen_at
		FROM devices WHERE id=$1::uuid`, id).
		Scan(&d.ID, &d.Hostname, &d.IP, &d.AgentVersion, &d.PublicKeyPEM,
			&d.CertificateFingerprint, &d.EnrolledAt, &d.LastSeenAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Device{}, ErrNotFound
	}
	return d, err
}

func (s *Postgres) ListDevices(ctx context.Context) ([]Device, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, hostname, host(ip), agent_version, public_key_pem,
		       certificate_fingerprint, enrolled_at, last_seen_at
		FROM devices ORDER BY hostname, enrolled_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		var d Device
		if err := rows.Scan(&d.ID, &d.Hostname, &d.IP, &d.AgentVersion, &d.PublicKeyPEM,
			&d.CertificateFingerprint, &d.EnrolledAt, &d.LastSeenAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Postgres) AcceptBatch(ctx context.Context, deviceID string, batch v1.Batch, receivedAt time.Time) (AcceptResult, error) {
	chainHash, err := v1.ChainHash(batch.PrevChainHash, batch.Events)
	if err != nil || chainHash != batch.BatchHash {
		return AcceptResult{}, ErrChainMismatch
	}
	var existingDevice, existingHash string
	err = s.pool.QueryRow(ctx, `SELECT device_id::text, batch_hash FROM event_batches WHERE batch_id=$1`, batch.BatchID).
		Scan(&existingDevice, &existingHash)
	if err == nil {
		if existingDevice != deviceID || existingHash != batch.BatchHash {
			return AcceptResult{}, ErrBatchConflict
		}
		return AcceptResult{Replayed: true}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return AcceptResult{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return AcceptResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var lastHash string
	var lastSequence uint64
	err = tx.QueryRow(ctx, `
		SELECT last_hash, last_sequence FROM device_chain_state
		WHERE device_id=$1::uuid FOR UPDATE`, deviceID).Scan(&lastHash, &lastSequence)
	if err != nil {
		return AcceptResult{}, err
	}
	if batch.PrevChainHash != lastHash {
		return AcceptResult{}, ErrChainMismatch
	}
	last := lastSequence
	for _, event := range batch.Events {
		if event.DeviceID != deviceID || event.Sequence <= last {
			return AcceptResult{}, ErrChainMismatch
		}
		last = event.Sequence
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO event_batches(batch_id, device_id, batch_hash, prev_chain_hash, signature, received_at, event_count)
		VALUES ($1, $2::uuid, $3, $4, $5, $6, $7)`,
		batch.BatchID, deviceID, batch.BatchHash, batch.PrevChainHash, batch.Signature,
		receivedAt, len(batch.Events)); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "event_batches_pkey" {
			return AcceptResult{}, ErrBatchConflict
		}
		return AcceptResult{}, err
	}
	inserted := 0
	for _, event := range batch.Events {
		storedEvent := event
		storedEvent.ReceivedAt = nil
		encoded, err := json.Marshal(storedEvent)
		if err != nil {
			return AcceptResult{}, err
		}
		tag, err := tx.Exec(ctx, `
			INSERT INTO events(event_id, device_id, batch_id, sequence, kind, collected_at,
			                   received_at, hostname, host_ip, clock_trust, event_json)
			VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9::inet, $10, $11::jsonb)
			`,
			event.ID, deviceID, batch.BatchID, event.Sequence, string(event.Kind),
			event.CollectedAt, receivedAt, event.Host.Hostname, event.Host.IP,
			string(event.ClockTrust), encoded)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "events_pkey" {
				return AcceptResult{}, ErrBatchConflict
			}
			return AcceptResult{}, err
		}
		inserted += int(tag.RowsAffected())
	}
	if _, err := tx.Exec(ctx, `
		UPDATE device_chain_state SET last_hash=$2, last_sequence=$3 WHERE device_id=$1::uuid`,
		deviceID, batch.BatchHash, last); err != nil {
		return AcceptResult{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE devices SET last_seen_at=$2 WHERE id=$1::uuid`, deviceID, receivedAt); err != nil {
		return AcceptResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return AcceptResult{}, err
	}
	return AcceptResult{Inserted: inserted}, nil
}

func (s *Postgres) ListEvents(ctx context.Context, deviceID string, limit int) ([]EventRecord, error) {
	query := `SELECT event_json, received_at FROM events`
	args := []any{}
	if deviceID != "" {
		query += ` WHERE device_id=$1::uuid`
		args = append(args, deviceID)
	}
	query += fmt.Sprintf(` ORDER BY collected_at DESC LIMIT %d`, limit)
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EventRecord
	for rows.Next() {
		var raw []byte
		var record EventRecord
		if err := rows.Scan(&raw, &record.ReceivedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &record.Event); err != nil {
			return nil, err
		}
		out = append(out, record)
	}
	return out, rows.Err()
}

func (s *Postgres) WriteAudit(ctx context.Context, audit AuditRecord) error {
	details, _ := json.Marshal(audit.Details)
	_, err := s.pool.Exec(ctx, `
		INSERT INTO admin_audit(actor, action, target, result, occurred_at, details)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
		audit.Actor, audit.Action, audit.Target, audit.Result, audit.OccurredAt, details)
	return err
}
