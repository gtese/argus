package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	DefaultCheckInterval    = 15 * time.Minute
	DefaultActivationWindow = 5 * time.Minute
)

type WatchdogSpawner func(context.Context, string, time.Duration) error

type retryableError struct {
	err error
}

func (e retryableError) Error() string { return e.err.Error() }
func (e retryableError) Unwrap() error { return e.err }

func retryable(err error) error {
	if err == nil {
		return nil
	}
	var existing retryableError
	if errors.As(err, &existing) {
		return err
	}
	return retryableError{err: err}
}

func isRetryable(err error) bool {
	var target retryableError
	return errors.As(err, &target)
}

type Config struct {
	ServerURL        string
	StateDir         string
	BinaryPath       string
	UnitPath         string
	CAPath           string
	CurrentVersion   string
	PublicKey        ed25519.PublicKey
	AllowRollback    bool
	CheckInterval    time.Duration
	ActivationWindow time.Duration
	Client           *http.Client
	SpawnWatchdog    WatchdogSpawner
	Now              func() time.Time
}

type Updater struct {
	cfg     Config
	mu      sync.Mutex
	checkMu sync.Mutex
	state   State
	onError func(error)
}

func New(cfg Config) (*Updater, error) {
	if len(cfg.PublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("release public key must be 32 bytes")
	}
	parsed, err := url.Parse(strings.TrimSpace(cfg.ServerURL))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return nil, errors.New("release server URL must be an absolute HTTPS URL")
	}
	for name, value := range map[string]string{
		"state directory": cfg.StateDir,
		"binary path":     cfg.BinaryPath,
		"unit path":       cfg.UnitPath,
		"CA path":         cfg.CAPath,
	} {
		if !filepath.IsAbs(value) || filepath.Clean(value) != value {
			return nil, fmt.Errorf("%s must be absolute and clean", name)
		}
	}
	if cfg.CurrentVersion == "" {
		return nil, errors.New("current agent version is required")
	}
	if _, err := parseVersion(cfg.CurrentVersion); err != nil {
		return nil, fmt.Errorf("current agent version: %w", err)
	}
	if cfg.CheckInterval <= 0 {
		cfg.CheckInterval = DefaultCheckInterval
	}
	if cfg.ActivationWindow <= 0 {
		cfg.ActivationWindow = DefaultActivationWindow
	}
	if cfg.ActivationWindow < 10*time.Second {
		return nil, errors.New("activation window must be at least 10s")
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.SpawnWatchdog == nil {
		cfg.SpawnWatchdog = func(ctx context.Context, script string, window time.Duration) error {
			return spawnWatchdogWithSystemd(ctx, script, window)
		}
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create updater state directory: %w", err)
	}
	if err := os.Chmod(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	state, err := loadState(cfg.StateDir, cfg.Now())
	if err != nil {
		return nil, err
	}
	updater := &Updater{cfg: cfg}
	if err := updater.reconcileStartup(&state); err != nil {
		return nil, err
	}
	updater.state = state
	return updater, nil
}

func (u *Updater) SetErrorHandler(handler func(error)) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.onError = handler
}

func (u *Updater) State() State {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.state
}

func (u *Updater) reconcileStartup(state *State) error {
	now := u.cfg.Now()
	compiled := u.cfg.CurrentVersion
	switch state.Status {
	case "":
		state.Status = StatusIdle
	case StatusActivating:
		if state.AttemptedVersion == compiled {
			// The new binary is running; confirmation is deferred until a
			// heartbeat is accepted by the server.
			return saveState(u.cfg.StateDir, *state, now)
		}
		if _, err := os.Stat(filepath.Join(u.cfg.StateDir, "rollback-complete")); err == nil {
			state.HighestPublishedAt = maxPublishedAt(state.HighestPublishedAt, state.AttemptedPublished)
			state.HighestReleaseSeq = maxReleaseSequence(state.HighestReleaseSeq, state.AttemptedReleaseSeq)
			state.Status = StatusRolledBack
			state.LastError = "new version failed activation and was rolled back"
			state.RollbackCount++
			state.CurrentVersion = compiled
			state.ActivationDeadline = time.Time{}
			state.Attempts = 0
			state.Retryable = false
			state.NextAttemptAt = time.Time{}
			_ = os.Remove(filepath.Join(u.cfg.StateDir, "rollback-complete"))
			_ = os.Remove(filepath.Join(u.cfg.StateDir, "upgrade-watchdog.sh"))
			state.BackupDirectory = ""
			return saveState(u.cfg.StateDir, *state, now)
		}
		state.CurrentVersion = compiled
		return saveState(u.cfg.StateDir, *state, now)
	}
	if state.CurrentVersion == "" {
		state.CurrentVersion = compiled
		state.Status = StatusIdle
	} else if state.CurrentVersion != compiled {
		state.PreviousVersion = state.CurrentVersion
		state.CurrentVersion = compiled
		state.Status = StatusIdle
	}
	if state.Status == StatusIdle {
		removeBackupDirectory(filepath.Join(u.cfg.StateDir, "update-backup"))
		removeStagingDirectory(filepath.Join(u.cfg.StateDir, "update-staging"))
		_ = os.Remove(filepath.Join(u.cfg.StateDir, "upgrade-watchdog.sh"))
	}
	if state.Status == StatusFailed && !state.Retryable {
		state.NextAttemptAt = time.Time{}
	}
	return saveState(u.cfg.StateDir, *state, now)
}

func (u *Updater) Run(ctx context.Context) {
	u.runCheck(ctx)
	ticker := time.NewTicker(u.cfg.CheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			u.runCheck(ctx)
		}
	}
}

func (u *Updater) runCheck(ctx context.Context) {
	if err := u.CheckNow(ctx); err != nil && !errors.Is(err, context.Canceled) {
		u.mu.Lock()
		handler := u.onError
		u.mu.Unlock()
		if handler != nil {
			handler(err)
		}
	}
}

func (u *Updater) CheckNow(ctx context.Context) error {
	u.checkMu.Lock()
	defer u.checkMu.Unlock()
	u.mu.Lock()
	state := u.state
	u.mu.Unlock()

	if state.Status == StatusActivating {
		state, _ = loadState(u.cfg.StateDir, u.cfg.Now())
		if err := u.reconcileStartup(&state); err != nil {
			return err
		}
		u.mu.Lock()
		u.state = state
		u.mu.Unlock()
		if state.Status == StatusActivating {
			return nil
		}
	}
	release, found, err := u.fetchCurrentRelease(ctx)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	compare, err := compareVersions(release.Manifest.Version, u.cfg.CurrentVersion)
	if err != nil {
		return err
	}
	if compare == 0 {
		return nil
	}
	if release.Manifest.Version == state.AttemptedVersion && state.Status == StatusRolledBack {
		return nil
	}
	if err := u.validateReleaseIntent(state, release.Manifest, compare); err != nil {
		return err
	}
	if compare < 0 {
		if !u.cfg.AllowRollback || release.Manifest.Version != state.PreviousVersion ||
			release.Manifest.Rollback == nil ||
			release.Manifest.Rollback.FromVersion != u.cfg.CurrentVersion ||
			release.Manifest.Rollback.ToVersion != release.Manifest.Version {
			return fmt.Errorf("refusing release downgrade from %s to %s", u.cfg.CurrentVersion, release.Manifest.Version)
		}
	}
	if release.Manifest.Rollback != nil && compare >= 0 {
		return errors.New("rollback manifest must target a lower version")
	}
	if release.Manifest.Version == state.AttemptedVersion && state.Status == StatusFailed {
		if !state.Retryable || u.cfg.Now().Before(state.NextAttemptAt) {
			return nil
		}
	}
	staging, err := u.downloadAndVerify(ctx, release.Manifest)
	if err != nil {
		u.recordFailure(release.Manifest.Version, release.Manifest, err)
		return err
	}
	if err := u.install(ctx, state, release.Manifest, staging); err != nil {
		u.recordFailure(release.Manifest.Version, release.Manifest, err)
		return err
	}
	return nil
}

func (u *Updater) validateReleaseIntent(state State, manifest Manifest, compare int) error {
	now := u.cfg.Now().UTC()
	if !state.HighestPublishedAt.IsZero() && !manifest.PublishedAt.After(state.HighestPublishedAt) {
		return errors.New("release manifest published_at is not newer than the last accepted release")
	}
	if state.HighestReleaseSeq > 0 &&
		(manifest.ReleaseSequence == 0 || manifest.ReleaseSequence <= state.HighestReleaseSeq) {
		return errors.New("release sequence does not advance the last accepted release")
	}
	if manifest.PublishedAt.After(now.Add(MaxReleaseFutureSkew)) {
		return errors.New("release manifest is published too far in the future")
	}
	if compare < 0 && manifest.Rollback == nil {
		return errors.New("downgrade requires an explicit signed rollback intent")
	}
	if compare > 0 && manifest.Rollback != nil {
		return errors.New("rollback intent cannot authorize an upgrade")
	}
	return nil
}

func (u *Updater) recordFailure(version string, manifest Manifest, cause error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.state.Status = StatusFailed
	u.state.AttemptedVersion = version
	u.state.AttemptedPublished = manifest.PublishedAt
	u.state.AttemptedReleaseSeq = manifest.ReleaseSequence
	if u.state.PreviousVersion == "" {
		u.state.PreviousVersion = u.state.CurrentVersion
	}
	u.state.LastError = cause.Error()
	u.state.Retryable = isRetryable(cause)
	u.state.Attempts++
	if u.state.Retryable {
		exponent := u.state.Attempts
		if exponent > 7 {
			exponent = 7
		}
		delay := 30 * time.Second * time.Duration(1<<(exponent-1))
		if delay > time.Hour {
			delay = time.Hour
		}
		u.state.NextAttemptAt = u.cfg.Now().Add(delay).UTC()
	} else {
		u.state.NextAttemptAt = time.Time{}
	}
	_ = saveState(u.cfg.StateDir, u.state, u.cfg.Now())
}

func (u *Updater) install(ctx context.Context, state State, manifest Manifest, staging string) error {
	backupDir := filepath.Join(u.cfg.StateDir, "update-backup")
	if _, err := os.Lstat(backupDir); err == nil {
		removeStagingDirectory(staging)
		return errors.New("a previous update backup directory still exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		removeStagingDirectory(staging)
		return err
	}
	script, err := writeWatchdog(u.cfg, backupDir, staging, manifest, u.cfg.ActivationWindow)
	if err != nil {
		removeStagingDirectory(staging)
		return err
	}
	state.Status = StatusActivating
	state.AttemptedVersion = manifest.Version
	state.AttemptedPublished = manifest.PublishedAt
	state.AttemptedReleaseSeq = manifest.ReleaseSequence
	state.PreviousVersion = state.CurrentVersion
	state.BackupDirectory = backupDir
	state.LastError = ""
	state.ActivationDeadline = u.cfg.Now().Add(u.cfg.ActivationWindow).UTC()
	state.Attempts = 0
	state.Retryable = false
	state.NextAttemptAt = time.Time{}
	if err := saveState(u.cfg.StateDir, state, u.cfg.Now()); err != nil {
		removeStagingDirectory(staging)
		_ = os.Remove(script)
		return err
	}
	if err := u.cfg.SpawnWatchdog(ctx, script, u.cfg.ActivationWindow); err != nil {
		removeStagingDirectory(staging)
		_ = os.Remove(script)
		state.Status = StatusFailed
		state.LastError = err.Error()
		state.BackupDirectory = ""
		state.ActivationDeadline = time.Time{}
		state.Retryable = true
		state.Attempts++
		state.NextAttemptAt = u.cfg.Now().Add(30 * time.Second).UTC()
		_ = saveState(u.cfg.StateDir, state, u.cfg.Now())
		return err
	}
	u.mu.Lock()
	u.state = state
	u.mu.Unlock()
	return nil
}

func removeBackupDirectory(dir string) {
	for _, name := range []string{"agent.bak", "agent.absent", "unit.bak", "unit.absent", "ca.bak", "ca.absent"} {
		_ = os.Remove(filepath.Join(dir, name))
	}
	_ = os.Remove(dir)
}

func removeStagingDirectory(dir string) {
	for _, name := range []string{agentArtifact, serviceArtifact, caArtifact} {
		_ = os.Remove(filepath.Join(dir, name))
	}
	_ = os.Remove(dir)
}

func maxPublishedAt(left, right time.Time) time.Time {
	if right.After(left) {
		return right
	}
	return left
}

func maxReleaseSequence(left, right uint64) uint64 {
	if right > left {
		return right
	}
	return left
}

// ConfirmHeartbeat is called only after the server accepts a heartbeat from
// the newly activated binary.
func (u *Updater) ConfirmHeartbeat(version string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.state.Status != StatusActivating {
		return nil
	}
	now := u.cfg.Now()
	if version == u.state.AttemptedVersion {
		u.state.HighestPublishedAt = maxPublishedAt(u.state.HighestPublishedAt, u.state.AttemptedPublished)
		u.state.HighestReleaseSeq = maxReleaseSequence(u.state.HighestReleaseSeq, u.state.AttemptedReleaseSeq)
		u.state.PreviousVersion = u.state.CurrentVersion
		u.state.CurrentVersion = version
		u.state.AttemptedVersion = ""
		u.state.AttemptedPublished = time.Time{}
		u.state.AttemptedReleaseSeq = 0
		u.state.Status = StatusIdle
		u.state.LastError = ""
		u.state.BackupDirectory = ""
		u.state.ActivationDeadline = time.Time{}
		u.state.Attempts = 0
		u.state.Retryable = false
		u.state.NextAttemptAt = time.Time{}
		if err := saveState(u.cfg.StateDir, u.state, now); err != nil {
			return err
		}
		if err := atomicWrite(filepath.Join(u.cfg.StateDir, "activation-confirmed"), []byte("confirmed\n"), 0o600); err != nil {
			return err
		}
		_ = os.Remove(filepath.Join(u.cfg.StateDir, "upgrade-watchdog.sh"))
		removeStagingDirectory(filepath.Join(u.cfg.StateDir, "update-staging"))
		return nil
	}
	if _, err := os.Stat(filepath.Join(u.cfg.StateDir, "rollback-complete")); err == nil {
		u.state.HighestPublishedAt = maxPublishedAt(u.state.HighestPublishedAt, u.state.AttemptedPublished)
		u.state.HighestReleaseSeq = maxReleaseSequence(u.state.HighestReleaseSeq, u.state.AttemptedReleaseSeq)
		u.state.Status = StatusRolledBack
		u.state.LastError = "new version failed activation and was rolled back"
		u.state.RollbackCount++
		u.state.CurrentVersion = version
		u.state.BackupDirectory = ""
		u.state.ActivationDeadline = time.Time{}
		u.state.Attempts = 0
		u.state.Retryable = false
		u.state.NextAttemptAt = time.Time{}
		_ = os.Remove(filepath.Join(u.cfg.StateDir, "rollback-complete"))
		_ = os.Remove(filepath.Join(u.cfg.StateDir, "upgrade-watchdog.sh"))
		return saveState(u.cfg.StateDir, u.state, now)
	}
	return nil
}

func (u *Updater) fetchCurrentRelease(ctx context.Context) (SignedRelease, bool, error) {
	endpoint := strings.TrimRight(u.cfg.ServerURL, "/") + "/agent/v1/releases/current"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return SignedRelease{}, false, err
	}
	resp, err := u.cfg.Client.Do(req)
	if err != nil {
		return SignedRelease{}, false, retryable(fmt.Errorf("check current release: %w", err))
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusNoContent {
		return SignedRelease{}, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("release endpoint returned HTTP %d", resp.StatusCode)
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			return SignedRelease{}, false, retryable(err)
		}
		return SignedRelease{}, false, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*MaxManifestBytes+1))
	if err != nil {
		return SignedRelease{}, false, retryable(err)
	}
	if len(body) > 2*MaxManifestBytes {
		return SignedRelease{}, false, errors.New("release response is too large")
	}
	if header := strings.TrimSpace(resp.Header.Get("X-Argus-Release-Signature")); header != "" {
		release, err := ParseSignedRelease(body, []byte(header), u.cfg.PublicKey)
		return release, err == nil, err
	}
	var envelope struct {
		Manifest     json.RawMessage `json:"manifest"`
		ManifestB64  string          `json:"manifest_b64"`
		Signature    string          `json:"signature"`
		SignatureB64 string          `json:"signature_b64"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return SignedRelease{}, false, errors.New("decode release response envelope")
	}
	var manifestBytes []byte
	switch {
	case envelope.ManifestB64 != "":
		manifestBytes, err = base64.StdEncoding.DecodeString(envelope.ManifestB64)
	case len(envelope.Manifest) > 0 && envelope.Manifest[0] == '"':
		var manifestText string
		err = json.Unmarshal(envelope.Manifest, &manifestText)
		manifestBytes = []byte(manifestText)
	case len(envelope.Manifest) > 0:
		manifestBytes = append([]byte(nil), envelope.Manifest...)
	default:
		err = errors.New("release response has no manifest")
	}
	if err != nil {
		return SignedRelease{}, false, fmt.Errorf("decode release manifest envelope: %w", err)
	}
	signature := envelope.Signature
	if envelope.SignatureB64 != "" {
		signatureBytes, decodeErr := base64.StdEncoding.DecodeString(envelope.SignatureB64)
		if decodeErr != nil {
			return SignedRelease{}, false, errors.New("release response has invalid signature encoding")
		}
		signature = base64.StdEncoding.EncodeToString(signatureBytes)
	}
	if signature == "" {
		return SignedRelease{}, false, errors.New("release response has no signature")
	}
	release, err := ParseSignedRelease(manifestBytes, []byte(signature), u.cfg.PublicKey)
	return release, err == nil, err
}

func (u *Updater) downloadAndVerify(ctx context.Context, manifest Manifest) (string, error) {
	staging := filepath.Join(u.cfg.StateDir, "update-staging")
	if _, err := os.Lstat(staging); err == nil {
		return "", errors.New("release staging directory already exists")
	}
	if err := os.Mkdir(staging, 0o700); err != nil {
		return "", fmt.Errorf("create release staging directory: %w", err)
	}
	if err := os.Chmod(staging, 0o700); err != nil {
		return "", err
	}
	success := false
	defer func() {
		if !success {
			removeStagingDirectory(staging)
		}
	}()
	specs := []struct {
		name   string
		digest string
	}{
		{agentArtifact, manifest.AgentSHA256},
		{serviceArtifact, manifest.ServiceSHA256},
		{caArtifact, manifest.CASHA256},
	}
	for _, spec := range specs {
		if err := u.downloadArtifact(ctx, manifest.Version, spec.name, spec.digest, staging); err != nil {
			return "", err
		}
	}
	for _, spec := range specs {
		data, err := readRegularFile(filepath.Join(staging, spec.name))
		if err != nil {
			return "", err
		}
		if err := verifyArtifact(spec.name, data, spec.digest); err != nil {
			return "", err
		}
	}
	success = true
	return staging, nil
}

func (u *Updater) downloadArtifact(ctx context.Context, version, name, digest, staging string) error {
	endpoint := strings.TrimRight(u.cfg.ServerURL, "/") + "/agent/v1/releases/" +
		url.PathEscape(version) + "/artifacts/" + url.PathEscape(name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	resp, err := u.cfg.Client.Do(req)
	if err != nil {
		return retryable(fmt.Errorf("download %s: %w", name, err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("download %s returned HTTP %d", name, resp.StatusCode)
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			return retryable(err)
		}
		return err
	}
	path := filepath.Join(staging, name)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create staged artifact %s: %w", name, err)
	}
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(file, hasher), io.LimitReader(resp.Body, MaxArtifactBytes+1))
	if copyErr == nil && written > MaxArtifactBytes {
		copyErr = errors.New("artifact exceeds size limit")
	}
	if copyErr == nil {
		copyErr = file.Sync()
	}
	closeErr := file.Close()
	if copyErr != nil {
		return retryable(fmt.Errorf("download %s: %w", name, copyErr))
	}
	if closeErr != nil {
		return closeErr
	}
	if !strings.EqualFold(hex.EncodeToString(hasher.Sum(nil)), digest) {
		return fmt.Errorf("artifact %s failed SHA-256 verification", name)
	}
	data, err := readRegularFile(path)
	if err != nil {
		return err
	}
	return verifyArtifact(name, data, digest)
}
