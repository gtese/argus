package store

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/eventpolicy"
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
	if _, err := s.pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version integer PRIMARY KEY,
		applied_at timestamptz NOT NULL DEFAULT now()
	)`); err != nil {
		return err
	}
	versions := []struct {
		version int
		file    string
	}{
		{1, "migrations/0001_init.sql"},
		{2, "migrations/0002_destination_rules_alerts_oidc.sql"},
		{3, "migrations/0003_phase2_integrity_fixes.sql"},
		{4, "migrations/0004_content_fingerprints_archive.sql"},
		{5, "migrations/0005_fingerprint_current_order.sql"},
		{6, "migrations/0006_scan_deploy.sql"},
		{7, "migrations/0007_release_telemetry.sql"},
		{8, "migrations/0008_alert_rules.sql"},
		{9, "migrations/0009_quiet_inventory_process_whitelist.sql"},
		{10, "migrations/0010_accounts.sql"},
		{11, "migrations/0011_ip_intelligence.sql"},
		{12, "migrations/0012_device_inventory.sql"},
		{13, "migrations/0013_event_policy.sql"},
		{14, "migrations/0014_review_hardening.sql"},
		{15, "migrations/0015_gateway_dlp_context.sql"},
		{16, "migrations/0016_user_whitelist.sql"},
	}
	for _, migration := range versions {
		var exists bool
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version=$1)`, migration.version).Scan(&exists); err != nil {
			return err
		}
		if exists {
			continue
		}
		sql, err := migrations.ReadFile(migration.file)
		if err != nil {
			return fmt.Errorf("read migration: %w", err)
		}
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(sql)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("apply migration %d: %w", migration.version, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES ($1)`, migration.version); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	return nil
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
	if session.AuthMethod == "" {
		session.AuthMethod = "local"
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO sessions(token_hash, username, auth_method, subject, expires_at) VALUES ($1, $2, $3, $4, $5)`,
		session.TokenHash, session.Username, session.AuthMethod, session.Subject, session.ExpiresAt)
	return err
}

func (s *Postgres) GetSession(ctx context.Context, tokenHash string) (Session, error) {
	var session Session
	err := s.pool.QueryRow(ctx, `
		SELECT token_hash, username, auth_method, subject, expires_at FROM sessions
		WHERE token_hash=$1 AND expires_at > now()`, tokenHash).
		Scan(&session.TokenHash, &session.Username, &session.AuthMethod, &session.Subject, &session.ExpiresAt)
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
	role, ok := NormalizeDeviceRole(token.Role)
	if !ok {
		return fmt.Errorf("invalid enrollment role %q", token.Role)
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO enrollment_tokens(token_hash, label, role, created_by, expires_at)
		VALUES ($1, $2, $3, $4, $5)`, token.TokenHash, token.Label, role, token.CreatedBy, token.ExpiresAt)
	return err
}

func (s *Postgres) EnrollDevice(ctx context.Context, tokenHash string, device Device, now time.Time) (Device, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Device{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var storedRole string
	err = tx.QueryRow(ctx, `
		SELECT role FROM enrollment_tokens
		WHERE token_hash=$1 AND used_at IS NULL AND expires_at > $2
		FOR UPDATE`, tokenHash, now).Scan(&storedRole)
	if errors.Is(err, pgx.ErrNoRows) {
		return Device{}, ErrTokenUnavailable
	}
	if err != nil {
		return Device{}, err
	}
	role, ok := NormalizeDeviceRole(storedRole)
	if !ok {
		return Device{}, fmt.Errorf("invalid stored enrollment role %q", storedRole)
	}
	device.Role = role
	_, err = tx.Exec(ctx, `
		INSERT INTO devices(id, hostname, ip, role, agent_version, public_key_pem, certificate_fingerprint, enrolled_at)
		VALUES ($1::uuid, $2, $3::inet, $4, $5, $6, $7, $8)`,
		device.ID, device.Hostname, device.IP, role, device.AgentVersion, device.PublicKeyPEM,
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
	if _, err := tx.Exec(ctx, `
		INSERT INTO gateway_chain_state(gateway_id, last_hash)
		VALUES ($1::uuid, '')`, device.ID); err != nil {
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
		SELECT id::text, hostname, host(ip), role, agent_version, public_key_pem,
		       certificate_fingerprint, enrolled_at, last_seen_at,
		       update_state, previous_version, update_target_version,
		       rollback_count, update_error, last_release_check_at
		FROM devices WHERE id=$1::uuid`, id).
		Scan(&d.ID, &d.Hostname, &d.IP, &d.Role, &d.AgentVersion, &d.PublicKeyPEM,
			&d.CertificateFingerprint, &d.EnrolledAt, &d.LastSeenAt,
			&d.UpdateState, &d.PreviousVersion, &d.UpdateTargetVersion,
			&d.RollbackCount, &d.UpdateError, &d.LastReleaseCheckAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Device{}, ErrNotFound
	}
	return d, err
}

func (s *Postgres) RenewDeviceCertificate(ctx context.Context, id, publicKeyPEM, fingerprint string, _ time.Time) (Device, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE devices
		SET public_key_pem=$2, certificate_fingerprint=$3
		WHERE id=$1::uuid`, id, publicKeyPEM, fingerprint)
	if err != nil {
		return Device{}, err
	}
	if tag.RowsAffected() != 1 {
		return Device{}, ErrNotFound
	}
	return s.GetDevice(ctx, id)
}

func (s *Postgres) ListDevices(ctx context.Context) ([]Device, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, hostname, host(ip), role, agent_version, public_key_pem,
		       certificate_fingerprint, enrolled_at, last_seen_at,
		       update_state, previous_version, update_target_version,
		       rollback_count, update_error, last_release_check_at
		FROM devices ORDER BY hostname, enrolled_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		var d Device
		if err := rows.Scan(&d.ID, &d.Hostname, &d.IP, &d.Role, &d.AgentVersion, &d.PublicKeyPEM,
			&d.CertificateFingerprint, &d.EnrolledAt, &d.LastSeenAt,
			&d.UpdateState, &d.PreviousVersion, &d.UpdateTargetVersion,
			&d.RollbackCount, &d.UpdateError, &d.LastReleaseCheckAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if err := s.loadDeviceInventory(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Postgres) DeleteDevice(ctx context.Context, id string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var lockedID string
	err = tx.QueryRow(ctx, `SELECT id::text FROM devices WHERE id=$1::uuid FOR UPDATE`, id).Scan(&lockedID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var batchCount int
	if err := tx.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM event_batches WHERE device_id=$1::uuid) +
		       (SELECT count(*) FROM gateway_batches WHERE gateway_id=$1::uuid)`, id).Scan(&batchCount); err != nil {
		return err
	}
	if batchCount != 0 {
		return ErrConflict
	}
	if _, err := tx.Exec(ctx, `UPDATE enrollment_tokens SET device_id=NULL WHERE device_id=$1::uuid`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM devices WHERE id=$1::uuid`, id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// DeleteUnobservedEnrollment removes only the device bound to a specific
// one-time enrollment token when it has never submitted evidence. A device
// that already reported data is retained, preserving the audit trail.
func (s *Postgres) DeleteUnobservedEnrollment(ctx context.Context, tokenHash string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var deviceID *string
	err = tx.QueryRow(ctx, `
		SELECT device_id::text
		FROM enrollment_tokens
		WHERE token_hash=$1`, tokenHash).Scan(&deviceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if deviceID == nil {
		return nil
	}
	var lockedID string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM devices WHERE id=$1::uuid FOR UPDATE`, *deviceID).Scan(&lockedID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	var batchCount int
	if err := tx.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM event_batches WHERE device_id=$1::uuid) +
		       (SELECT count(*) FROM gateway_batches WHERE gateway_id=$1::uuid)`, *deviceID).Scan(&batchCount); err != nil {
		return err
	}
	if batchCount != 0 {
		return ErrConflict
	}
	tag, err := tx.Exec(ctx, `
		UPDATE enrollment_tokens SET device_id=NULL
		WHERE token_hash=$1 AND device_id=$2::uuid`, tokenHash, *deviceID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return nil
	}
	if _, err := tx.Exec(ctx, `DELETE FROM devices WHERE id=$1::uuid`, *deviceID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Postgres) UpsertAccounts(ctx context.Context, deviceID string, actors []*v1.Actor, at time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := upsertAccountsTx(ctx, tx, deviceID, mergeAccountActors(deviceID, "", actors, at)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Postgres) ListAccounts(ctx context.Context, query AccountQuery) ([]Account, error) {
	limit := query.Limit
	if limit < 1 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	conditions := make([]string, 0, 3)
	args := make([]any, 0, 4)
	addArg := func(value any) string {
		args = append(args, value)
		return fmt.Sprintf("$%d", len(args))
	}
	if query.DeviceID != "" {
		conditions = append(conditions, "a.device_id="+addArg(query.DeviceID)+"::uuid")
	}
	if query.Source != "" {
		conditions = append(conditions, "a.account_source="+addArg(query.Source))
	}
	if query.Search != "" {
		searchArg := addArg(query.Search)
		uidQuery := strings.TrimPrefix(strings.ToLower(query.Search), "uid:")
		uidArg := addArg(uidQuery)
		conditions = append(conditions, "(position(lower("+searchArg+") in lower(a.username)) > 0 OR "+
			"position(lower("+searchArg+") in lower(d.hostname)) > 0 OR a.uid::text="+uidArg+")")
	}
	where := ""
	if len(conditions) > 0 {
		where = " WHERE " + strings.Join(conditions, " AND ")
	}
	limitArg := addArg(limit)
	rows, err := s.pool.Query(ctx, `
		SELECT a.device_id::text, d.hostname, a.uid, a.username, a.account_source,
		       a.first_seen_at, a.last_seen_at
		FROM accounts a
		JOIN devices d ON d.id=a.device_id`+where+`
		ORDER BY lower(a.username), a.uid, d.hostname, a.device_id
		LIMIT `+limitArg, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Account, 0)
	for rows.Next() {
		var account Account
		var uid int64
		if err := rows.Scan(&account.DeviceID, &account.Hostname, &uid, &account.Username,
			&account.AccountSource, &account.FirstSeenAt, &account.LastSeenAt); err != nil {
			return nil, err
		}
		if uid < 0 || uid > int64(^uint32(0)) {
			return nil, fmt.Errorf("account uid out of range: %d", uid)
		}
		account.UID = uint32(uid)
		out = append(out, account)
	}
	return out, rows.Err()
}

func upsertAccountsTx(ctx context.Context, tx pgx.Tx, deviceID string, accounts []Account) error {
	for _, account := range accounts {
		if _, err := tx.Exec(ctx, `
			INSERT INTO accounts(
				device_id, uid, username, account_source, first_seen_at, last_seen_at
			) VALUES ($1::uuid, $2, $3, $4, $5, $6)
			ON CONFLICT (device_id, uid) DO UPDATE SET
				username=CASE
					WHEN accounts.account_source='unknown' AND EXCLUDED.account_source<>'unknown' THEN EXCLUDED.username
					WHEN EXCLUDED.account_source='unknown' AND accounts.account_source<>'unknown' THEN accounts.username
					WHEN EXCLUDED.last_seen_at >= accounts.last_seen_at THEN EXCLUDED.username
					ELSE accounts.username
				END,
				account_source=CASE
					WHEN accounts.account_source='unknown' AND EXCLUDED.account_source<>'unknown' THEN EXCLUDED.account_source
					WHEN EXCLUDED.account_source='unknown' AND accounts.account_source<>'unknown' THEN accounts.account_source
					WHEN EXCLUDED.last_seen_at >= accounts.last_seen_at THEN EXCLUDED.account_source
					ELSE accounts.account_source
				END,
				first_seen_at=LEAST(accounts.first_seen_at, EXCLUDED.first_seen_at),
				last_seen_at=GREATEST(accounts.last_seen_at, EXCLUDED.last_seen_at)`,
			deviceID, int64(account.UID), account.Username, account.AccountSource,
			account.FirstSeenAt, account.LastSeenAt); err != nil {
			return err
		}
	}
	return nil
}

func (s *Postgres) AcceptBatch(ctx context.Context, deviceID string, batch v1.Batch, receivedAt time.Time) (AcceptResult, error) {
	for _, event := range batch.Events {
		if err := ValidateContentMatch(event); err != nil {
			return AcceptResult{}, err
		}
	}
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
	// Per-device chain continuity is enforced by the FOR UPDATE lock on
	// device_chain_state, while alert updates use per-key advisory locks.
	// Serializable isolation adds cross-device predicate conflicts on the
	// shared alerts table and turns normal concurrent uploads into transient
	// HTTP 500 responses. Read Committed plus the explicit row locks preserves
	// ordering without coupling unrelated devices.
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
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
	releaseDevice := Device{ID: deviceID}
	err = tx.QueryRow(ctx, `
		SELECT hostname, agent_version, update_state, previous_version,
		       update_target_version, rollback_count, update_error, last_release_check_at
		FROM devices WHERE id=$1::uuid FOR UPDATE`, deviceID).
		Scan(&releaseDevice.Hostname, &releaseDevice.AgentVersion, &releaseDevice.UpdateState,
			&releaseDevice.PreviousVersion, &releaseDevice.UpdateTargetVersion,
			&releaseDevice.RollbackCount, &releaseDevice.UpdateError, &releaseDevice.LastReleaseCheckAt)
	if err != nil {
		return AcceptResult{}, err
	}
	rollbackAudit := ApplyReleaseTelemetry(&releaseDevice, batch.Events, receivedAt)
	if batch.PrevChainHash != lastHash {
		return AcceptResult{}, ErrChainMismatch
	}
	ruleRows, err := tx.Query(ctx, `
		SELECT id::text, rule_type, value, label, reason, created_by, created_at
		FROM destination_rules ORDER BY created_at`)
	if err != nil {
		return AcceptResult{}, err
	}
	var rules []DestinationRule
	for ruleRows.Next() {
		var rule DestinationRule
		if err := ruleRows.Scan(&rule.ID, &rule.RuleType, &rule.Value, &rule.Label, &rule.Reason, &rule.CreatedBy, &rule.CreatedAt); err != nil {
			ruleRows.Close()
			return AcceptResult{}, err
		}
		rules = append(rules, rule)
	}
	if err := ruleRows.Err(); err != nil {
		ruleRows.Close()
		return AcceptResult{}, err
	}
	ruleRows.Close()
	processRows, err := tx.Query(ctx, `
		SELECT executable FROM process_whitelist WHERE enabled=true`)
	if err != nil {
		return AcceptResult{}, err
	}
	whitelistSet := make(map[string]struct{})
	for processRows.Next() {
		var executable string
		if err := processRows.Scan(&executable); err != nil {
			processRows.Close()
			return AcceptResult{}, err
		}
		whitelistSet[executable] = struct{}{}
	}
	if err := processRows.Err(); err != nil {
		processRows.Close()
		return AcceptResult{}, err
	}
	processRows.Close()
	userRows, err := tx.Query(ctx, `SELECT username FROM user_whitelist WHERE enabled=true`)
	if err != nil {
		return AcceptResult{}, err
	}
	userWhitelistSet := make(map[string]struct{})
	for userRows.Next() {
		var username string
		if err := userRows.Scan(&username); err != nil {
			userRows.Close()
			return AcceptResult{}, err
		}
		userWhitelistSet[userWhitelistKey(username)] = struct{}{}
	}
	if err := userRows.Err(); err != nil {
		userRows.Close()
		return AcceptResult{}, err
	}
	userRows.Close()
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
		classification := ""
		if storedEvent.Flow != nil {
			classification = ClassifyDestination(storedEvent.Flow, rules)
		}
		if err := ValidateContentClassification(storedEvent, classification); err != nil {
			return AcceptResult{}, err
		}
		policy := eventpolicy.Classify(storedEvent, classification)
		encoded, err := json.Marshal(storedEvent)
		if err != nil {
			return AcceptResult{}, err
		}
		tag, err := tx.Exec(ctx, `
			INSERT INTO events(event_id, device_id, batch_id, sequence, kind, collected_at,
			                   received_at, hostname, host_ip, clock_trust, event_json, classification,
			                   internal_only, event_origin, actor_type, security_relevance)
			VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9::inet, $10, $11::jsonb, $12, $13,
			        $14, $15, $16)
			`,
			event.ID, deviceID, batch.BatchID, event.Sequence, string(event.Kind),
			event.CollectedAt, receivedAt, event.Host.Hostname, event.Host.IP,
			string(event.ClockTrust), encoded, classification,
			event.Kind == v1.EventKindClientHeartbeat,
			policy.Origin, policy.ActorType, policy.SecurityRelevance)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "events_pkey" {
				return AcceptResult{}, ErrBatchConflict
			}
			return AcceptResult{}, err
		}
		inserted += int(tag.RowsAffected())
		if err := upsertDeviceInventoryTx(ctx, tx, deviceID, storedEvent, receivedAt); err != nil {
			return AcceptResult{}, err
		}
		if storedEvent.Kind == v1.EventKindNetworkConnect && storedEvent.Flow != nil && classification == "external" {
			executable := ""
			if storedEvent.Process != nil {
				executable = storedEvent.Process.Executable
			}
			actorName := ""
			if storedEvent.Actor != nil {
				actorName = storedEvent.Actor.Username
			}
			if !processAlertSuppressed(executable, whitelistSet) &&
				!UserAlertSuppressed(actorName, userWhitelistSet) {
				if err := upsertExternalAlertTx(ctx, tx, storedEvent, alertObservedAt(storedEvent, receivedAt)); err != nil {
					return AcceptResult{}, err
				}
			}
		}
		if storedEvent.Kind == v1.EventKindContentMatch && classification == "external" {
			if err := upsertContentAlertTx(ctx, tx, storedEvent, alertObservedAt(storedEvent, receivedAt)); err != nil {
				return AcceptResult{}, err
			}
		}
		if storedEvent.Kind == v1.EventKindBrowserNavigate {
			if err := upsertBrowserAlertTx(ctx, tx, storedEvent, alertObservedAt(storedEvent, receivedAt), rules); err != nil {
				return AcceptResult{}, err
			}
		}
	}
	if _, err := tx.Exec(ctx, `
		UPDATE device_chain_state SET last_hash=$2, last_sequence=$3 WHERE device_id=$1::uuid`,
		deviceID, batch.BatchHash, last); err != nil {
		return AcceptResult{}, err
	}
	if err := upsertAccountsTx(ctx, tx, deviceID, mergeAccountEvents(deviceID, batch.Events, receivedAt)); err != nil {
		return AcceptResult{}, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE devices SET last_seen_at=$2, agent_version=$3, update_state=$4,
		       previous_version=$5, update_target_version=$6, rollback_count=$7,
		       update_error=$8, last_release_check_at=$9
		WHERE id=$1::uuid`,
		deviceID, receivedAt, releaseDevice.AgentVersion, releaseDevice.UpdateState,
		releaseDevice.PreviousVersion, releaseDevice.UpdateTargetVersion,
		releaseDevice.RollbackCount, releaseDevice.UpdateError, releaseDevice.LastReleaseCheckAt); err != nil {
		return AcceptResult{}, err
	}
	if rollbackAudit != nil {
		details, _ := json.Marshal(rollbackAudit.Details)
		if _, err := tx.Exec(ctx, `
			INSERT INTO admin_audit(actor, action, target, result, occurred_at, details)
			VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
			rollbackAudit.Actor, rollbackAudit.Action, rollbackAudit.Target,
			rollbackAudit.Result, rollbackAudit.OccurredAt, details); err != nil {
			return AcceptResult{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return AcceptResult{}, err
	}
	return AcceptResult{Inserted: inserted}, nil
}

func upsertExternalAlertTx(ctx context.Context, tx pgx.Tx, event v1.Event, now time.Time) error {
	actor, process := "", ""
	if event.Actor != nil {
		actor = event.Actor.Username
	}
	if event.Process != nil {
		process = event.Process.Executable
	}
	key := alertDedupeKey(event.DeviceID, actor, process, event.Flow.DestinationIP, event.Flow.Domain)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, key); err != nil {
		return err
	}
	var existingID string
	err := tx.QueryRow(ctx, `
		SELECT id::text FROM alerts
		WHERE dedupe_key=$1 AND status <> 'closed' AND last_seen_at >= $2
		ORDER BY last_seen_at DESC LIMIT 1 FOR UPDATE`,
		key, now.Add(-5*time.Minute)).Scan(&existingID)
	if err == nil {
		updated := newExternalAlert(existingID, key, event, actor, process, now)
		evidence, marshalErr := json.Marshal(updated.Evidence)
		if marshalErr != nil {
			return marshalErr
		}
		_, err = tx.Exec(ctx, `
			UPDATE alerts
			SET last_seen_at=$2, occurrence_count=occurrence_count+1,
			    last_event_id=$3::uuid, updated_at=$2, message=$4,
			    evidence=evidence || $5::jsonb,
			    destination_domain=CASE WHEN destination_domain='' THEN $6 ELSE destination_domain END,
			    destination_ip=CASE WHEN destination_ip IS NULL THEN NULLIF($7,'')::inet ELSE destination_ip END
			WHERE id=$1::uuid`,
			existingID, now, event.ID, updated.Message, evidence,
			updated.DestinationDomain, updated.DestinationIP)
		return err
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	id, err := newUUID()
	if err != nil {
		return err
	}
	alert := newExternalAlert(id, key, event, actor, process, now)
	evidence, err := json.Marshal(alert.Evidence)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO alerts(
			id, dedupe_key, kind, severity, status, title, message, device_id,
			actor, process, destination_ip, destination_domain, first_seen_at,
			last_seen_at, occurrence_count, last_event_id, created_at, updated_at,
			evidence
		) VALUES (
			$1::uuid, $2, $3, $4, $5, $6, $7, $8::uuid,
			$9, $10, $11::inet, $12, $13, $14, $15, $16::uuid, $17, $18,
			$19::jsonb
		)`,
		alert.ID, alert.DedupeKey, alert.Kind, alert.Severity, alert.Status,
		alert.Title, alert.Message, alert.DeviceID, alert.Actor, alert.Process,
		alert.DestinationIP, alert.DestinationDomain, alert.FirstSeenAt,
		alert.LastSeenAt, alert.OccurrenceCount, alert.LastEventID,
		alert.CreatedAt, alert.UpdatedAt, evidence)
	return err
}

func (s *Postgres) ListEvents(ctx context.Context, deviceID string, limit int) ([]EventRecord, error) {
	out, _, err := s.ListEventsPage(ctx, EventQuery{DeviceID: deviceID, Limit: limit})
	return out, err
}

func (s *Postgres) ListEventsPage(ctx context.Context, eventQuery EventQuery) ([]EventRecord, bool, error) {
	sqlText := `SELECT event_json, received_at, classification, internal_only,
	                   event_origin, actor_type, security_relevance
	            FROM events`
	args := []any{}
	filters := make([]string, 0, 3)
	if eventQuery.DeviceID != "" {
		args = append(args, eventQuery.DeviceID)
		filters = append(filters, fmt.Sprintf(`device_id=$%d::uuid`, len(args)))
	}
	if eventQuery.Kind != "" {
		args = append(args, eventQuery.Kind)
		filters = append(filters, fmt.Sprintf(`kind=$%d`, len(args)))
	}
	if !eventQuery.IncludeInternal {
		filters = append(filters, `internal_only=false`)
	}
	if eventQuery.NetworkAlertCandidates {
		filters = append(filters, `(classification='external' OR event_json->'flow'->>'via_proxy'='true')`)
	}
	switch eventQuery.Scope {
	case "", "all":
	case "security":
		filters = append(filters, `security_relevance IN ('security','audit','unknown','')`)
	case "operations":
		filters = append(filters, `security_relevance='operations'`)
	default:
		return nil, false, ErrInvalidEvidence
	}
	if !eventQuery.BeforeAt.IsZero() && eventQuery.BeforeID != "" {
		args = append(args, eventQuery.BeforeAt, eventQuery.BeforeID)
		filters = append(filters, fmt.Sprintf(`(collected_at,event_id)<($%d,$%d::uuid)`, len(args)-1, len(args)))
	}
	if len(filters) > 0 {
		sqlText += ` WHERE ` + strings.Join(filters, ` AND `)
	}
	limit := eventQuery.Limit
	if limit < 1 {
		limit = 100
	}
	args = append(args, limit+1)
	sqlText += fmt.Sprintf(` ORDER BY collected_at DESC,event_id DESC LIMIT $%d`, len(args))
	rows, err := s.pool.Query(ctx, sqlText, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []EventRecord
	for rows.Next() {
		var raw []byte
		var record EventRecord
		if err := rows.Scan(&raw, &record.ReceivedAt, &record.Classification, &record.Internal,
			&record.Origin, &record.ActorType, &record.SecurityRelevance); err != nil {
			return nil, false, err
		}
		if err := json.Unmarshal(raw, &record.Event); err != nil {
			return nil, false, err
		}
		if record.Event.Flow != nil && record.Classification != "" {
			flow := *record.Event.Flow
			flow.WhitelistDecision = record.Classification
			record.Event.Flow = &flow
		}
		out = append(out, record)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

func (s *Postgres) WriteAudit(ctx context.Context, audit AuditRecord) error {
	details, _ := json.Marshal(audit.Details)
	_, err := s.pool.Exec(ctx, `
		INSERT INTO admin_audit(actor, action, target, result, occurred_at, details)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
		audit.Actor, audit.Action, audit.Target, audit.Result, audit.OccurredAt, details)
	return err
}

func (s *Postgres) ListDestinationRules(ctx context.Context) ([]DestinationRule, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, rule_type, value, label, reason, created_by, created_at
		FROM destination_rules ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]DestinationRule, 0)
	for rows.Next() {
		var rule DestinationRule
		if err := rows.Scan(&rule.ID, &rule.RuleType, &rule.Value, &rule.Label, &rule.Reason, &rule.CreatedBy, &rule.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, rule)
	}
	return out, rows.Err()
}

func (s *Postgres) CreateDestinationRule(ctx context.Context, rule DestinationRule) (DestinationRule, error) {
	if rule.ID == "" {
		id, err := newUUID()
		if err != nil {
			return DestinationRule{}, err
		}
		rule.ID = id
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO destination_rules(id, rule_type, value, label, reason, created_by, created_at)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7)`,
		rule.ID, rule.RuleType, rule.Value, rule.Label, rule.Reason, rule.CreatedBy, rule.CreatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return DestinationRule{}, ErrConflict
		}
		return DestinationRule{}, err
	}
	return rule, nil
}

func (s *Postgres) DeleteDestinationRule(ctx context.Context, id, actor, reason string, now time.Time) (DestinationRule, error) {
	var rule DestinationRule
	err := s.pool.QueryRow(ctx, `
		DELETE FROM destination_rules WHERE id=$1::uuid
		RETURNING id::text, rule_type, value, label, reason, created_by, created_at`, id).
		Scan(&rule.ID, &rule.RuleType, &rule.Value, &rule.Label, &rule.Reason, &rule.CreatedBy, &rule.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return DestinationRule{}, ErrNotFound
	}
	return rule, err
}

func (s *Postgres) ListAlerts(ctx context.Context, status string, limit int) ([]Alert, error) {
	page, err := s.ListAlertsPage(ctx, AlertQuery{Status: status, Limit: limit})
	return page.Alerts, err
}

func (s *Postgres) ListAlertsPage(ctx context.Context, query AlertQuery) (AlertPage, error) {
	if query.Status == "" {
		query.Status = "all"
	}
	if query.Limit <= 0 {
		query.Limit = 100
	}
	cursor, err := DecodeAlertCursor(query.Cursor)
	if err != nil {
		return AlertPage{}, err
	}

	facetSQL, facetArgs := facetCandidateQuery(query)
	facetRows, err := s.pool.Query(ctx, facetSQL, facetArgs...)
	if err != nil {
		return AlertPage{}, err
	}
	facetCandidates := make([]Alert, 0)
	for facetRows.Next() {
		var alert Alert
		if err := facetRows.Scan(&alert.Kind, &alert.Severity, &alert.Status, &alert.DeviceID); err != nil {
			facetRows.Close()
			return AlertPage{}, err
		}
		facetCandidates = append(facetCandidates, alert)
	}
	if err := facetRows.Err(); err != nil {
		facetRows.Close()
		return AlertPage{}, err
	}
	facetRows.Close()
	// Search/time predicates were already applied by facetCandidateQuery.
	// Keep only category/severity/device/status facets for in-memory counting.
	facetQuery := query
	facetQuery.From, facetQuery.To, facetQuery.Search = nil, nil, ""
	facets := buildAlertFacetsForQuery(facetCandidates, facetQuery)

	builder := &alertSQLBuilder{}
	whereClauses := make([]string, 0, 3)
	if filters := builder.alertFilters(query, true); filters != "" {
		whereClauses = append(whereClauses, "("+filters+")")
	}
	if clause := alertCursorClause(builder, cursor); clause != "" {
		whereClauses = append(whereClauses, clause)
	}
	limitPlaceholder := builder.add(query.Limit + 1)
	sql := `
		SELECT a.id::text, a.dedupe_key, a.kind, a.severity, a.status, a.title, a.message,
		       COALESCE(a.device_id::text, ''), a.actor, a.process,
		       COALESCE(host(a.destination_ip), ''),
		       a.destination_domain, a.first_seen_at, a.last_seen_at, a.occurrence_count,
		       COALESCE(a.last_event_id::text, ''), a.created_at, a.updated_at,
		       a.subject, a.resource, a.evidence
		FROM alerts a` + joinAlertWhere(whereClauses) +
		` ORDER BY ` + alertSeverityRankSQL + ` DESC, a.last_seen_at DESC, a.id DESC
		LIMIT ` + limitPlaceholder
	rows, err := s.pool.Query(ctx, sql, builder.args...)
	if err != nil {
		return AlertPage{}, err
	}
	defer rows.Close()
	out := make([]Alert, 0, query.Limit)
	for rows.Next() {
		alert, err := scanAlert(rows)
		if err != nil {
			return AlertPage{}, err
		}
		out = append(out, normalizeAlert(alert))
	}
	if err := rows.Err(); err != nil {
		return AlertPage{}, err
	}
	page := AlertPage{Alerts: make([]Alert, 0, query.Limit), Facets: facets}
	if len(out) > query.Limit {
		page.HasMore = true
		out = out[:query.Limit]
		page.NextCursor, err = EncodeAlertCursor(out[len(out)-1])
		if err != nil {
			return AlertPage{}, err
		}
	}
	page.Alerts = append(page.Alerts, out...)
	return page, nil
}

func (s *Postgres) UpsertAlert(ctx context.Context, candidate Alert, now time.Time, window time.Duration) (Alert, error) {
	if candidate.DedupeKey == "" || candidate.Kind == "" {
		return Alert{}, ErrInvalidEvidence
	}
	storeAlertDetails(&candidate)
	evidence, err := json.Marshal(candidate.Evidence)
	if err != nil {
		return Alert{}, err
	}
	if candidate.Evidence == nil {
		evidence = []byte(`{}`)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Alert{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, candidate.Kind+":"+candidate.DedupeKey); err != nil {
		return Alert{}, err
	}
	var cutoff *time.Time
	if window > 0 {
		value := now.Add(-window)
		cutoff = &value
	}
	var existingID, existingStatus string
	var existingEvidenceRaw []byte
	err = tx.QueryRow(ctx, `
		SELECT id::text, status, evidence FROM alerts
		WHERE dedupe_key=$1 AND kind=$2
		  AND (($3::timestamptz IS NULL AND status <> 'closed')
		       OR ($3::timestamptz IS NOT NULL AND GREATEST(last_seen_at, updated_at) >= $3))
		ORDER BY CASE WHEN status='closed' THEN 1 ELSE 0 END, GREATEST(last_seen_at, updated_at) DESC
		LIMIT 1 FOR UPDATE`,
		candidate.DedupeKey, candidate.Kind, cutoff).Scan(&existingID, &existingStatus, &existingEvidenceRaw)
	if err == nil {
		if existingStatus == "closed" {
			row := tx.QueryRow(ctx, `
				SELECT id::text, dedupe_key, kind, severity, status, title, message,
				       COALESCE(device_id::text, ''), actor, process,
				       COALESCE(host(destination_ip), ''),
				       destination_domain, first_seen_at, last_seen_at, occurrence_count,
				       COALESCE(last_event_id::text, ''), created_at, updated_at,
				       subject, resource, evidence
				FROM alerts WHERE id=$1::uuid`, existingID)
			alert, scanErr := scanAlert(row)
			if scanErr != nil {
				return Alert{}, scanErr
			}
			if err := tx.Commit(ctx); err != nil {
				return Alert{}, err
			}
			return alert, nil
		}
		increment := candidate.OccurrenceCount
		if increment < 0 {
			increment = 0
		}
		if candidate.Evidence != nil {
			var existingEvidence map[string]any
			if len(existingEvidenceRaw) > 0 {
				_ = json.Unmarshal(existingEvidenceRaw, &existingEvidence)
			}
			candidate.Evidence = mergeRemoteFileEvidence(existingEvidence, candidate.Evidence)
			evidence, err = json.Marshal(candidate.Evidence)
			if err != nil {
				return Alert{}, err
			}
		}
		if _, err := tx.Exec(ctx, `
			UPDATE alerts SET last_seen_at=$2, updated_at=$2,
			       occurrence_count=occurrence_count+$3,
			       title=CASE WHEN $4='' THEN title ELSE $4 END,
			       message=CASE WHEN $5='' THEN message ELSE $5 END,
			       subject=CASE WHEN $6='' THEN subject ELSE $6 END,
			       resource=CASE WHEN $7='' THEN resource ELSE $7 END,
			       evidence=CASE WHEN $8::jsonb = '{}'::jsonb THEN evidence ELSE $8::jsonb END,
			       severity=CASE WHEN $9='' THEN severity ELSE $9 END
			WHERE id=$1::uuid`,
			existingID, now, increment, candidate.Title, candidate.Message,
			candidate.Subject, candidate.Resource, evidence, candidate.Severity); err != nil {
			return Alert{}, err
		}
		row := tx.QueryRow(ctx, `
			SELECT id::text, dedupe_key, kind, severity, status, title, message,
			       COALESCE(device_id::text, ''), actor, process,
			       COALESCE(host(destination_ip), ''),
			       destination_domain, first_seen_at, last_seen_at, occurrence_count,
			       COALESCE(last_event_id::text, ''), created_at, updated_at,
			       subject, resource, evidence
			FROM alerts WHERE id=$1::uuid`, existingID)
		alert, scanErr := scanAlert(row)
		if scanErr != nil {
			return Alert{}, scanErr
		}
		if err := tx.Commit(ctx); err != nil {
			return Alert{}, err
		}
		return alert, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Alert{}, err
	}
	candidate.ID, err = newUUID()
	if err != nil {
		return Alert{}, err
	}
	candidate.Status = "open"
	candidate.FirstSeenAt = now
	candidate.LastSeenAt = now
	candidate.CreatedAt = now
	candidate.UpdatedAt = now
	if candidate.OccurrenceCount <= 0 {
		candidate.OccurrenceCount = 1
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO alerts(
			id, dedupe_key, kind, severity, status, title, message,
			device_id, actor, process, destination_ip, destination_domain,
			first_seen_at, last_seen_at, occurrence_count, last_event_id,
			created_at, updated_at, subject, resource, evidence
		) VALUES (
			$1::uuid, $2, $3, $4, 'open', $5, $6,
			NULLIF($7, '')::uuid, $8, $9, NULLIF($10, '')::inet, $11,
			$12, $12, $13, NULLIF($14, '')::uuid, $12, $12, $15, $16, $17::jsonb
		)`,
		candidate.ID, candidate.DedupeKey, candidate.Kind, candidate.Severity,
		candidate.Title, candidate.Message, candidate.DeviceID, candidate.Actor,
		candidate.Process, candidate.DestinationIP, candidate.DestinationDomain,
		now, candidate.OccurrenceCount, candidate.LastEventID,
		candidate.Subject, candidate.Resource, evidence)
	if err != nil {
		return Alert{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Alert{}, err
	}
	return candidate, nil
}

func (s *Postgres) GetRuleBaseline(ctx context.Context, deviceID, kind string) (RuleBaseline, error) {
	var baseline RuleBaseline
	var raw []byte
	err := s.pool.QueryRow(ctx, `
		SELECT device_id::text, kind, payload, updated_at
		FROM rule_baselines WHERE device_id=$1::uuid AND kind=$2`,
		deviceID, kind).Scan(&baseline.DeviceID, &baseline.Kind, &raw, &baseline.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return RuleBaseline{}, ErrNotFound
	}
	if err != nil {
		return RuleBaseline{}, err
	}
	baseline.Payload = string(raw)
	return baseline, nil
}

func (s *Postgres) SaveRuleBaseline(ctx context.Context, baseline RuleBaseline) error {
	if baseline.DeviceID == "" || baseline.Kind == "" || !json.Valid([]byte(baseline.Payload)) {
		return ErrInvalidEvidence
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO rule_baselines(device_id, kind, payload, updated_at)
		VALUES ($1::uuid, $2, $3::jsonb, $4)
		ON CONFLICT (device_id, kind) DO UPDATE
		SET payload=EXCLUDED.payload, updated_at=EXCLUDED.updated_at`,
		baseline.DeviceID, baseline.Kind, baseline.Payload, baseline.UpdatedAt)
	return err
}

func (s *Postgres) AcknowledgeAlert(ctx context.Context, id, actor, reason string, now time.Time) (Alert, error) {
	return s.transitionAlert(ctx, id, "acknowledged", actor, reason, now)
}

func (s *Postgres) CloseAlert(ctx context.Context, id, actor, reason string, now time.Time) (Alert, error) {
	return s.transitionAlert(ctx, id, "closed", actor, reason, now)
}

func (s *Postgres) transitionAlert(ctx context.Context, id, target, actor, reason string, now time.Time) (Alert, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Alert{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	row := tx.QueryRow(ctx, `
		SELECT id::text, dedupe_key, kind, severity, status, title, message,
		       COALESCE(device_id::text, ''), actor, process,
		       COALESCE(host(destination_ip), ''),
		       destination_domain, first_seen_at, last_seen_at, occurrence_count,
		       COALESCE(last_event_id::text, ''), created_at, updated_at,
		       subject, resource, evidence
		FROM alerts WHERE id=$1::uuid FOR UPDATE`, id)
	alert, err := scanAlert(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Alert{}, ErrNotFound
	}
	if err != nil {
		return Alert{}, err
	}
	if alert.Status == target {
		return alert, nil
	}
	if target == "acknowledged" && alert.Status != "open" {
		return Alert{}, ErrInvalidTransition
	}
	from := alert.Status
	_, err = tx.Exec(ctx, `UPDATE alerts SET status=$2, updated_at=$3 WHERE id=$1::uuid`, id, target, now)
	if err != nil {
		return Alert{}, err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO alert_transitions(alert_id, from_status, to_status, actor, reason, occurred_at)
		VALUES ($1::uuid, $2, $3, $4, $5, $6)`, id, from, target, actor, reason, now)
	if err != nil {
		return Alert{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Alert{}, err
	}
	alert.Status = target
	alert.UpdatedAt = now
	return alert, nil
}

type alertScanner interface {
	Scan(...any) error
}

func scanAlert(row alertScanner) (Alert, error) {
	var alert Alert
	var evidenceRaw []byte
	err := row.Scan(
		&alert.ID, &alert.DedupeKey, &alert.Kind, &alert.Severity, &alert.Status,
		&alert.Title, &alert.Message, &alert.DeviceID, &alert.Actor, &alert.Process,
		&alert.DestinationIP, &alert.DestinationDomain, &alert.FirstSeenAt,
		&alert.LastSeenAt, &alert.OccurrenceCount, &alert.LastEventID,
		&alert.CreatedAt, &alert.UpdatedAt, &alert.Subject, &alert.Resource,
		&evidenceRaw,
	)
	if err == nil && len(evidenceRaw) > 0 {
		err = json.Unmarshal(evidenceRaw, &alert.Evidence)
	}
	if err == nil {
		hydrateAlertDetails(&alert)
	}
	return alert, err
}
