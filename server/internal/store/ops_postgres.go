package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

func (s *Postgres) FailInterruptedOps(ctx context.Context, at time.Time) error {
	if _, err := s.pool.Exec(ctx, `UPDATE scan_runs SET status='failed',error='server restarted while scan was active',finished_at=$1 WHERE status IN ('queued','running')`, at); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx, `UPDATE deployment_jobs SET status='failed',phase='failed',error='server restarted while deployment was active',finished_at=$1 WHERE status IN ('queued','running')`, at)
	return err
}

func (s *Postgres) CreateScanRun(ctx context.Context, run ScanRun) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO scan_runs
		(id,scope_cidr,status,requested_by,total_hosts,completed,hosts_up,error,created_at,started_at,finished_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		run.ID, run.ScopeCIDR, run.Status, run.RequestedBy, run.TotalHosts, run.Completed, run.HostsUp,
		run.Error, run.CreatedAt, run.StartedAt, run.FinishedAt)
	if isUniqueViolation(err) {
		return ErrConflict
	}
	return err
}

func (s *Postgres) UpdateScanRun(ctx context.Context, run ScanRun) error {
	tag, err := s.pool.Exec(ctx, `UPDATE scan_runs SET status=$2,total_hosts=$3,completed=$4,hosts_up=$5,error=$6,started_at=$7,finished_at=$8 WHERE id=$1`,
		run.ID, run.Status, run.TotalHosts, run.Completed, run.HostsUp, run.Error, run.StartedAt, run.FinishedAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Postgres) GetScanRun(ctx context.Context, id string) (ScanRun, error) {
	var r ScanRun
	err := s.pool.QueryRow(ctx, `SELECT id::text,scope_cidr::text,status,requested_by,total_hosts,completed,hosts_up,error,created_at,started_at,finished_at FROM scan_runs WHERE id=$1`, id).
		Scan(&r.ID, &r.ScopeCIDR, &r.Status, &r.RequestedBy, &r.TotalHosts, &r.Completed, &r.HostsUp, &r.Error, &r.CreatedAt, &r.StartedAt, &r.FinishedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ScanRun{}, ErrNotFound
	}
	return r, err
}

func (s *Postgres) ListScanRuns(ctx context.Context, limit int) ([]ScanRun, error) {
	rows, err := s.pool.Query(ctx, `SELECT id::text,scope_cidr::text,status,requested_by,total_hosts,completed,hosts_up,error,created_at,started_at,finished_at FROM scan_runs ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanRun{}
	for rows.Next() {
		var r ScanRun
		if err := rows.Scan(&r.ID, &r.ScopeCIDR, &r.Status, &r.RequestedBy, &r.TotalHosts, &r.Completed, &r.HostsUp, &r.Error, &r.CreatedAt, &r.StartedAt, &r.FinishedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Postgres) AddScanHost(ctx context.Context, h ScanHost) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO scan_hosts
		(run_id,address,reachable,open_ports,ssh_open,ssh_key_algorithm,ssh_key_fingerprint,ssh_key_public,observed_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (run_id,address) DO UPDATE SET reachable=EXCLUDED.reachable,open_ports=EXCLUDED.open_ports,ssh_open=EXCLUDED.ssh_open,ssh_key_algorithm=EXCLUDED.ssh_key_algorithm,ssh_key_fingerprint=EXCLUDED.ssh_key_fingerprint,ssh_key_public=EXCLUDED.ssh_key_public,observed_at=EXCLUDED.observed_at`,
		h.RunID, h.Address, h.Reachable, h.OpenPorts, h.SSHOpen, h.SSHHostKeyAlgorithm, h.SSHHostKeyFingerprint, h.SSHHostKeyPublic, h.ObservedAt)
	return err
}

func scanHostRows(rows pgx.Rows) ([]ScanHost, error) {
	defer rows.Close()
	out := []ScanHost{}
	for rows.Next() {
		var h ScanHost
		if err := rows.Scan(&h.RunID, &h.Address, &h.Reachable, &h.OpenPorts, &h.SSHOpen, &h.SSHHostKeyAlgorithm, &h.SSHHostKeyFingerprint, &h.SSHHostKeyPublic, &h.ObservedAt); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *Postgres) ListScanHosts(ctx context.Context, runID string, limit int) ([]ScanHost, error) {
	rows, err := s.pool.Query(ctx, `SELECT run_id::text,host(address),reachable,open_ports,ssh_open,ssh_key_algorithm,ssh_key_fingerprint,ssh_key_public,observed_at FROM scan_hosts WHERE run_id=$1 ORDER BY address LIMIT $2`, runID, limit)
	if err != nil {
		return nil, err
	}
	return scanHostRows(rows)
}

func (s *Postgres) LatestScannedHost(ctx context.Context, address string) (ScanHost, error) {
	rows, err := s.pool.Query(ctx, `SELECT run_id::text,host(address),reachable,open_ports,ssh_open,ssh_key_algorithm,ssh_key_fingerprint,ssh_key_public,observed_at FROM scan_hosts WHERE address=$1 ORDER BY observed_at DESC LIMIT 1`, address)
	if err != nil {
		return ScanHost{}, err
	}
	list, err := scanHostRows(rows)
	if err != nil {
		return ScanHost{}, err
	}
	if len(list) == 0 {
		return ScanHost{}, ErrNotFound
	}
	return list[0], nil
}

func (s *Postgres) CreateCredential(ctx context.Context, c SavedCredential) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO saved_credentials
		(id,label,host,port,username,auth_type,sudo_mode,reuse_allowed,secret_ciphertext,secret_nonce,sudo_ciphertext,sudo_nonce,created_by,created_at,rotated_at,last_used_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
		c.ID, c.Label, c.Host, c.Port, c.Username, c.AuthType, c.SudoMode, c.ReuseAllowed, c.SecretCiphertext, c.SecretNonce, c.SudoCiphertext, c.SudoNonce, c.CreatedBy, c.CreatedAt, c.RotatedAt, c.LastUsedAt)
	if isUniqueViolation(err) {
		return ErrConflict
	}
	return err
}

func credentialScan(row pgx.Row) (SavedCredential, error) {
	var c SavedCredential
	err := row.Scan(&c.ID, &c.Label, &c.Host, &c.Port, &c.Username, &c.AuthType, &c.SudoMode, &c.ReuseAllowed, &c.SecretCiphertext, &c.SecretNonce, &c.SudoCiphertext, &c.SudoNonce, &c.CreatedBy, &c.CreatedAt, &c.RotatedAt, &c.LastUsedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return SavedCredential{}, ErrNotFound
	}
	return c, err
}

func (s *Postgres) GetCredential(ctx context.Context, id string) (SavedCredential, error) {
	return credentialScan(s.pool.QueryRow(ctx, `SELECT id::text,label,host(host),port,username,auth_type,sudo_mode,reuse_allowed,secret_ciphertext,secret_nonce,sudo_ciphertext,sudo_nonce,created_by,created_at,rotated_at,last_used_at FROM saved_credentials WHERE id=$1`, id))
}

func (s *Postgres) ListCredentials(ctx context.Context, limit int) ([]SavedCredential, error) {
	rows, err := s.pool.Query(ctx, `SELECT id::text,label,host(host),port,username,auth_type,sudo_mode,reuse_allowed,secret_ciphertext,secret_nonce,sudo_ciphertext,sudo_nonce,created_by,created_at,rotated_at,last_used_at FROM saved_credentials ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SavedCredential{}
	for rows.Next() {
		c, err := credentialScan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Postgres) RotateCredential(ctx context.Context, c SavedCredential) error {
	tag, err := s.pool.Exec(ctx, `UPDATE saved_credentials SET label=$2,username=$3,auth_type=$4,sudo_mode=$5,secret_ciphertext=$6,secret_nonce=$7,sudo_ciphertext=$8,sudo_nonce=$9,rotated_at=$10 WHERE id=$1`,
		c.ID, c.Label, c.Username, c.AuthType, c.SudoMode, c.SecretCiphertext, c.SecretNonce, c.SudoCiphertext, c.SudoNonce, c.RotatedAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Postgres) MarkCredentialUsed(ctx context.Context, id string, at time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE saved_credentials SET last_used_at=$2 WHERE id=$1`, id, at)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Postgres) SetCredentialReuseAllowed(ctx context.Context, id string, allowed bool, _ time.Time) (SavedCredential, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE saved_credentials SET reuse_allowed=$2 WHERE id=$1`, id, allowed)
	if err != nil {
		return SavedCredential{}, err
	}
	if tag.RowsAffected() == 0 {
		return SavedCredential{}, ErrNotFound
	}
	return s.GetCredential(ctx, id)
}

func (s *Postgres) DeleteCredential(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM saved_credentials WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Postgres) CreateDeployment(ctx context.Context, j DeploymentJob) error {
	var cred any
	if j.SavedCredentialID != "" {
		cred = j.SavedCredentialID
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO deployment_jobs
		(id,host,port,username,auth_type,sudo_mode,expected_host_key_fp,saved_credential_id,status,phase,device_id,error,created_by,created_at,started_at,finished_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,NULLIF($8::text,'')::uuid,$9,$10,NULLIF($11,'')::uuid,$12,$13,$14,$15,$16)`,
		j.ID, j.Host, j.Port, j.Username, j.AuthType, j.SudoMode, j.ExpectedHostKeyFP, cred, j.Status, j.Phase, j.DeviceID, j.Error, j.CreatedBy, j.CreatedAt, j.StartedAt, j.FinishedAt)
	if isUniqueViolation(err) {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("create deployment: %w", err)
	}
	return nil
}

func (s *Postgres) UpdateDeployment(ctx context.Context, j DeploymentJob) error {
	tag, err := s.pool.Exec(ctx, `UPDATE deployment_jobs SET status=$2,phase=$3,device_id=NULLIF($4,'')::uuid,error=$5,started_at=$6,finished_at=$7 WHERE id=$1`,
		j.ID, j.Status, j.Phase, j.DeviceID, j.Error, j.StartedAt, j.FinishedAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func deploymentScan(row pgx.Row) (DeploymentJob, error) {
	var j DeploymentJob
	err := row.Scan(&j.ID, &j.Host, &j.Port, &j.Username, &j.AuthType, &j.SudoMode, &j.ExpectedHostKeyFP, &j.SavedCredentialID, &j.Status, &j.Phase, &j.DeviceID, &j.Error, &j.CreatedBy, &j.CreatedAt, &j.StartedAt, &j.FinishedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return DeploymentJob{}, ErrNotFound
	}
	return j, err
}

func (s *Postgres) GetDeployment(ctx context.Context, id string) (DeploymentJob, error) {
	return deploymentScan(s.pool.QueryRow(ctx, `SELECT id::text,host(host),port,username,auth_type,sudo_mode,expected_host_key_fp,COALESCE(saved_credential_id::text,''),status,phase,COALESCE(device_id::text,''),error,created_by,created_at,started_at,finished_at FROM deployment_jobs WHERE id=$1`, id))
}

func (s *Postgres) ListDeployments(ctx context.Context, limit int) ([]DeploymentJob, error) {
	rows, err := s.pool.Query(ctx, `SELECT id::text,host(host),port,username,auth_type,sudo_mode,expected_host_key_fp,COALESCE(saved_credential_id::text,''),status,phase,COALESCE(device_id::text,''),error,created_by,created_at,started_at,finished_at FROM deployment_jobs ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DeploymentJob{}
	for rows.Next() {
		j, err := deploymentScan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}
