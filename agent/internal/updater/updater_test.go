package updater

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fixture struct {
	release SignedRelease
	agent   []byte
	service []byte
	ca      []byte
}

func newFixture(t *testing.T, version string, publicKey ed25519.PublicKey, privateKey ed25519.PrivateKey) fixture {
	return newFixtureWith(t, version, publicKey, privateKey, nil)
}

func newFixtureWith(t *testing.T, version string, publicKey ed25519.PublicKey, privateKey ed25519.PrivateKey, mutate func(*Manifest)) fixture {
	t.Helper()
	agent := append([]byte("\x7fELF"), bytes.Repeat([]byte("A"), 128)...)
	service := []byte("[Unit]\nDescription=Argus\n[Service]\nExecStart=/usr/local/bin/argus-agent\n")
	ca := makeTestCA(t)
	digest := func(data []byte) string {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
	manifest := Manifest{
		Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH,
		PublishedAt: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC),
		AgentSHA256: digest(agent), ServiceSHA256: digest(service), CASHA256: digest(ca),
	}
	if mutate != nil {
		mutate(&manifest)
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(privateKey, raw)
	release, err := ParseSignedRelease(raw, []byte(base64.StdEncoding.EncodeToString(signature)), publicKey)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{release: release, agent: agent, service: service, ca: ca}
}

func makeTestCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Argus Test Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

type releaseServer struct {
	server  *httptest.Server
	fixture fixture
}

func startReleaseServer(t *testing.T, f fixture, modify func(http.ResponseWriter, *http.Request, string) bool) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if modify != nil && modify(w, r, "") {
			return
		}
		if r.URL.Path == "/agent/v1/releases/current" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Argus-Release-Signature", base64.StdEncoding.EncodeToString(f.release.Signature))
			_, _ = w.Write(f.release.ManifestBytes)
			return
		}
		prefix := "/agent/v1/releases/" + f.release.Manifest.Version + "/artifacts/"
		if strings.HasPrefix(r.URL.Path, prefix) {
			name := strings.TrimPrefix(r.URL.Path, prefix)
			if modify != nil && modify(w, r, name) {
				return
			}
			switch name {
			case agentArtifact:
				_, _ = w.Write(f.agent)
			case serviceArtifact:
				_, _ = w.Write(f.service)
			case caArtifact:
				_, _ = w.Write(f.ca)
			default:
				http.NotFound(w, r)
			}
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(server.Close)
	return server
}

type testEnv struct {
	cfg       Config
	oldAgent  []byte
	oldUnit   []byte
	oldCA     []byte
	spawned   string
	spawnErr  error
	spawnWait time.Duration
}

func newTestEnv(t *testing.T, server *httptest.Server, publicKey ed25519.PublicKey) *testEnv {
	t.Helper()
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	binDir := filepath.Join(root, "bin")
	unitDir := filepath.Join(root, "unit")
	caDir := filepath.Join(root, "ca")
	for _, dir := range []string{stateDir, binDir, unitDir, caDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	env := &testEnv{
		oldAgent: append([]byte("\x7fELF"), []byte("old-agent")...),
		oldUnit:  []byte("[Unit]\nDescription=old\n[Service]\nExecStart=/old\n"),
		oldCA:    makeTestCA(t),
	}
	env.cfg = Config{
		ServerURL: server.URL, StateDir: stateDir,
		BinaryPath:     filepath.Join(binDir, "argus-agent"),
		UnitPath:       filepath.Join(unitDir, "argus-agent.service"),
		CAPath:         filepath.Join(caDir, "argus-tri-ca.crt"),
		CurrentVersion: "1.0.0", PublicKey: publicKey,
		CheckInterval: time.Minute, ActivationWindow: 15 * time.Second,
		Client: server.Client(), Now: func() time.Time { return time.Date(2026, 12, 15, 13, 0, 0, 0, time.UTC) },
		SpawnWatchdog: func(_ context.Context, script string, window time.Duration) error {
			env.spawned = script
			env.spawnWait = window
			if env.spawnErr != nil {
				return env.spawnErr
			}
			if _, err := os.Stat(script); err != nil {
				return err
			}
			return nil
		},
	}
	for path, data := range map[string][]byte{
		env.cfg.BinaryPath: env.oldAgent, env.cfg.UnitPath: env.oldUnit, env.cfg.CAPath: env.oldCA,
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return env
}

func (e *testEnv) assertOldTargets(t *testing.T) {
	t.Helper()
	for path, want := range map[string][]byte{
		e.cfg.BinaryPath: e.oldAgent, e.cfg.UnitPath: e.oldUnit, e.cfg.CAPath: e.oldCA,
	} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s changed", path)
		}
	}
}

func TestCheckNowStagesSignedReleaseAndConfirmsOnHeartbeat(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, "1.1.0", publicKey, privateKey)
	server := startReleaseServer(t, f, nil)
	env := newTestEnv(t, server, publicKey)
	updater, err := New(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := updater.CheckNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The sandboxed running agent must not directly modify privileged target
	// paths. The independent watchdog performs the verified installation.
	env.assertOldTargets(t)
	state := updater.State()
	if state.Status != StatusActivating || state.AttemptedVersion != "1.1.0" {
		t.Fatalf("state = %+v", state)
	}
	if env.spawned == "" || env.spawnWait != 15*time.Second {
		t.Fatalf("watchdog was not scheduled: %q %s", env.spawned, env.spawnWait)
	}
	if _, err := os.Stat(filepath.Join(env.cfg.StateDir, "update-staging", agentArtifact)); err != nil {
		t.Fatalf("staged agent missing: %v", err)
	}
	scriptText, err := os.ReadFile(env.spawned)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"require_staged", "sha256sum", "backup_target", "install_atomic", "rollback"} {
		if !strings.Contains(string(scriptText), want) {
			t.Fatalf("watchdog missing %q", want)
		}
	}
	restartedConfig := env.cfg
	restartedConfig.CurrentVersion = "1.1.0"
	restarted, err := New(restartedConfig)
	if err != nil {
		t.Fatal(err)
	}
	if state := restarted.State(); state.Status != StatusActivating || state.CurrentVersion != "1.0.0" {
		t.Fatalf("activation state after restart = %+v", state)
	}
	if err := restarted.ConfirmHeartbeat("1.0.0"); err != nil {
		t.Fatal(err)
	}
	if state := restarted.State(); state.Status != StatusActivating {
		t.Fatalf("old-version heartbeat confirmed activation: %+v", state)
	}
	if err := restarted.ConfirmHeartbeat("1.1.0"); err != nil {
		t.Fatal(err)
	}
	state = restarted.State()
	if state.Status != StatusIdle || state.CurrentVersion != "1.1.0" || state.PreviousVersion != "1.0.0" {
		t.Fatalf("confirmed state = %+v", state)
	}
	if !state.HighestPublishedAt.Equal(f.release.Manifest.PublishedAt) {
		t.Fatalf("highest published_at = %s, want %s", state.HighestPublishedAt, f.release.Manifest.PublishedAt)
	}
	if _, err := os.Stat(filepath.Join(env.cfg.StateDir, "activation-confirmed")); err != nil {
		t.Fatalf("activation marker missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(env.cfg.StateDir, "update-staging")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging was not cleaned after confirmation: %v", err)
	}
}

func TestCheckNowRejectsBadSignature(t *testing.T) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	f := newFixture(t, "1.1.0", publicKey, privateKey)
	server := startReleaseServer(t, f, func(w http.ResponseWriter, r *http.Request, name string) bool {
		if r.URL.Path == "/agent/v1/releases/current" {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"manifest": string(f.release.ManifestBytes), "signature": base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)),
			})
			return true
		}
		return false
	})
	env := newTestEnv(t, server, publicKey)
	updater, err := New(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := updater.CheckNow(context.Background()); err == nil {
		t.Fatal("bad signature accepted")
	}
	env.assertOldTargets(t)
}

func TestCheckNowHashMismatchDoesNotInstall(t *testing.T) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	f := newFixture(t, "1.1.0", publicKey, privateKey)
	server := startReleaseServer(t, f, func(w http.ResponseWriter, r *http.Request, name string) bool {
		if name == agentArtifact {
			_, _ = w.Write([]byte("\x7fELFtampered"))
			return true
		}
		return false
	})
	env := newTestEnv(t, server, publicKey)
	updater, err := New(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := updater.CheckNow(context.Background()); err == nil {
		t.Fatal("hash mismatch accepted")
	}
	env.assertOldTargets(t)
	if state := updater.State(); state.Status != StatusFailed {
		t.Fatalf("state = %+v", state)
	}
	if _, err := os.Stat(filepath.Join(env.cfg.StateDir, "update-staging")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging directory was not cleaned: %v", err)
	}
}

func TestWatchdogSchedulingFailureLeavesTargetsUnchanged(t *testing.T) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	f := newFixture(t, "1.1.0", publicKey, privateKey)
	server := startReleaseServer(t, f, nil)
	env := newTestEnv(t, server, publicKey)
	env.spawnErr = errors.New("scheduler unavailable")
	updater, err := New(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := updater.CheckNow(context.Background()); err == nil {
		t.Fatal("expected scheduling error")
	}
	env.assertOldTargets(t)
	if state := updater.State(); state.Status != StatusFailed {
		t.Fatalf("state = %+v", state)
	}
	if _, err := os.Stat(filepath.Join(env.cfg.StateDir, "update-backup")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup was not cleaned: %v", err)
	}
	if _, err := os.Stat(filepath.Join(env.cfg.StateDir, "update-staging")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging was not cleaned: %v", err)
	}
}

func TestInterruptedDownloadLeavesCurrentVersion(t *testing.T) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	f := newFixture(t, "1.1.0", publicKey, privateKey)
	server := startReleaseServer(t, f, func(w http.ResponseWriter, r *http.Request, name string) bool {
		if name != agentArtifact {
			return false
		}
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(f.agent)+100))
		_, _ = w.Write(f.agent[:10])
		return true
	})
	env := newTestEnv(t, server, publicKey)
	updater, _ := New(env.cfg)
	if err := updater.CheckNow(context.Background()); err == nil {
		t.Fatal("truncated download accepted")
	}
	env.assertOldTargets(t)
}

func TestTransientDownloadFailureRetriesWithBackoff(t *testing.T) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	f := newFixture(t, "1.1.0", publicKey, privateKey)
	var attempts atomic.Int32
	server := startReleaseServer(t, f, func(w http.ResponseWriter, r *http.Request, name string) bool {
		if name == agentArtifact && attempts.Add(1) == 1 {
			http.Error(w, "temporary outage", http.StatusServiceUnavailable)
			return true
		}
		return false
	})
	env := newTestEnv(t, server, publicKey)
	now := time.Date(2026, 12, 15, 13, 0, 0, 0, time.UTC)
	env.cfg.Now = func() time.Time { return now }
	updater, err := New(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := updater.CheckNow(context.Background()); err == nil {
		t.Fatal("expected first download to fail")
	}
	state := updater.State()
	if state.Status != StatusFailed || !state.Retryable || state.NextAttemptAt.IsZero() {
		t.Fatalf("retry state = %+v", state)
	}
	if err := updater.CheckNow(context.Background()); err != nil {
		t.Fatalf("backoff check returned error: %v", err)
	}
	if attempts.Load() != 1 {
		t.Fatalf("retry happened before backoff: attempts=%d", attempts.Load())
	}
	now = state.NextAttemptAt.Add(time.Second)
	if err := updater.CheckNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("release was not retried: attempts=%d", attempts.Load())
	}
	if state := updater.State(); state.Status != StatusActivating {
		t.Fatalf("state after retry = %+v", state)
	}
}

func TestRolledBackVersionIsNotAutomaticallyRetried(t *testing.T) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	f := newFixture(t, "1.1.0", publicKey, privateKey)
	var currentRequests atomic.Int32
	server := startReleaseServer(t, f, func(w http.ResponseWriter, r *http.Request, name string) bool {
		if r.URL.Path == "/agent/v1/releases/current" {
			currentRequests.Add(1)
		}
		return false
	})
	env := newTestEnv(t, server, publicKey)
	updater, err := New(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := updater.CheckNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(env.cfg.StateDir, "rollback-complete"),
		[]byte("rollback\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	if err := updater.ConfirmHeartbeat("1.0.0"); err != nil {
		t.Fatal(err)
	}
	state := updater.State()
	if state.Status != StatusRolledBack || state.AttemptedVersion != "1.1.0" {
		t.Fatalf("rollback state = %+v", state)
	}
	env.spawned = ""
	if err := updater.CheckNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if env.spawned != "" || updater.State().Status != StatusRolledBack {
		t.Fatalf("rolled back version was staged again: spawned=%q state=%+v", env.spawned, updater.State())
	}
}

func TestDowngradeRejectedUnlessExplicitlyAllowed(t *testing.T) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	f := newFixture(t, "1.1.0", publicKey, privateKey)
	server := startReleaseServer(t, f, nil)
	env := newTestEnv(t, server, publicKey)
	env.cfg.CurrentVersion = "2.0.0"
	updater, err := New(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := updater.CheckNow(context.Background()); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("downgrade error = %v", err)
	}
	env.assertOldTargets(t)
}

func TestSignedRollbackRequiresOptInAndPreviousVersion(t *testing.T) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	f := newFixtureWith(t, "1.9.0", publicKey, privateKey, func(manifest *Manifest) {
		manifest.ReleaseSequence = 7
		manifest.Rollback = &RollbackIntent{FromVersion: "2.0.0", ToVersion: "1.9.0"}
	})
	server := startReleaseServer(t, f, nil)
	env := newTestEnv(t, server, publicKey)
	env.cfg.CurrentVersion = "2.0.0"
	env.cfg.AllowRollback = true
	now := env.cfg.Now()
	if err := saveState(env.cfg.StateDir, State{
		CurrentVersion: "2.0.0", PreviousVersion: "1.9.0", Status: StatusIdle,
	}, now); err != nil {
		t.Fatal(err)
	}
	updater, err := New(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := updater.CheckNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if state := updater.State(); state.Status != StatusActivating || state.AttemptedVersion != "1.9.0" {
		t.Fatalf("rollback state = %+v", state)
	}
	if err := updater.ConfirmHeartbeat("1.9.0"); err != nil {
		t.Fatal(err)
	}
	if state := updater.State(); state.CurrentVersion != "1.9.0" || state.PreviousVersion != "2.0.0" {
		t.Fatalf("confirmed rollback state = %+v", state)
	}
}

func TestRollbackManifestReplayIsRejected(t *testing.T) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	f := newFixtureWith(t, "1.9.0", publicKey, privateKey, func(manifest *Manifest) {
		manifest.ReleaseSequence = 9
		manifest.Rollback = &RollbackIntent{FromVersion: "2.0.0", ToVersion: "1.9.0"}
	})
	server := startReleaseServer(t, f, nil)
	env := newTestEnv(t, server, publicKey)
	env.cfg.CurrentVersion = "2.0.0"
	env.cfg.AllowRollback = true
	now := env.cfg.Now()
	if err := saveState(env.cfg.StateDir, State{
		CurrentVersion: "2.0.0", PreviousVersion: "1.9.0", Status: StatusIdle,
		HighestPublishedAt: f.release.Manifest.PublishedAt,
		HighestReleaseSeq:  f.release.Manifest.ReleaseSequence,
	}, now); err != nil {
		t.Fatal(err)
	}
	updater, err := New(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := updater.CheckNow(context.Background()); err == nil || !strings.Contains(err.Error(), "not newer") {
		t.Fatalf("replayed rollback error = %v", err)
	}
	env.assertOldTargets(t)
}

func TestWatchdogScriptIsValidAndReferencesBackups(t *testing.T) {
	root := t.TempDir()
	cfg := Config{StateDir: root, BinaryPath: "/usr/local/bin/argus-agent", UnitPath: "/etc/systemd/system/argus-agent.service", CAPath: "/etc/pki/ca-trust/source/anchors/argus-tri-ca.crt"}
	manifest := Manifest{
		AgentSHA256: strings.Repeat("a", 64), ServiceSHA256: strings.Repeat("b", 64), CASHA256: strings.Repeat("c", 64),
	}
	script, err := writeWatchdog(cfg, filepath.Join(root, "backup"), filepath.Join(root, "staging"), manifest, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{
		"activation-confirmed", "rollback-complete", "require_staged", "sha256sum",
		"backup_target", "install_atomic", "restore_file", "systemctl restart argus-agent.service", "agent.bak",
		"sync",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("watchdog missing %q", want)
		}
	}
	if output, err := exec.Command("/bin/sh", "-n", script).CombinedOutput(); err != nil {
		t.Fatalf("watchdog syntax: %v %s", err, output)
	}
}

func writeExecutable(t *testing.T, dir, name, body string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
}

func watchdogFixture(t *testing.T) (Config, fixture, artifacts, string, string) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, "1.1.0", publicKey, privateKey)
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	for _, dir := range []string{stateDir, filepath.Join(root, "bin"), filepath.Join(root, "unit"), filepath.Join(root, "ca")} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfg := Config{
		StateDir: stateDir, BinaryPath: filepath.Join(root, "bin", "argus-agent"),
		UnitPath: filepath.Join(root, "unit", "argus-agent.service"),
		CAPath:   filepath.Join(root, "ca", "argus-tri-ca.crt"),
	}
	oldAgent := append([]byte("\x7fELF"), []byte("old-agent")...)
	oldUnit := []byte("[Unit]\nDescription=old\n[Service]\nExecStart=/old\n")
	oldCA := makeTestCA(t)
	for path, data := range map[string][]byte{cfg.BinaryPath: oldAgent, cfg.UnitPath: oldUnit, cfg.CAPath: oldCA} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	staging := filepath.Join(stateDir, "update-staging")
	if err := os.Mkdir(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{agentArtifact: f.agent, serviceArtifact: f.service, caArtifact: f.ca} {
		if err := os.WriteFile(filepath.Join(staging, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	backup := filepath.Join(stateDir, "update-backup")
	script, err := writeWatchdog(cfg, backup, staging, f.release.Manifest, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	fakeBin := filepath.Join(root, "fakebin")
	if err := os.Mkdir(fakeBin, 0o700); err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, fakeBin, "systemctl", "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$SYSTEMCTL_LOG\"\nexit 0\n")
	writeExecutable(t, fakeBin, "update-ca-trust", "#!/bin/sh\nexit 0\n")
	return cfg, f, artifacts{agent: oldAgent, service: oldUnit, ca: oldCA}, script, fakeBin
}

func TestWatchdogInstallsVerifiedReleaseAndConfirms(t *testing.T) {
	cfg, f, _, script, fakeBin := watchdogFixture(t)
	writeExecutable(t, fakeBin, "sleep", "#!/bin/sh\nexit 0\n")
	confirmed := filepath.Join(cfg.StateDir, "activation-confirmed")
	if err := os.WriteFile(confirmed, []byte("confirmed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "systemctl.log")
	cmd := exec.Command("/bin/sh", script)
	cmd.Env = append(os.Environ(), "PATH="+fakeBin+":"+os.Getenv("PATH"), "SYSTEMCTL_LOG="+logPath)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("watchdog failed: %v: %s", err, output)
	}
	for path, want := range map[string][]byte{cfg.BinaryPath: f.agent, cfg.UnitPath: f.service, cfg.CAPath: f.ca} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s was not installed: %v", path, err)
		}
	}
	for _, path := range []string{confirmed, filepath.Join(cfg.StateDir, "update-staging"), filepath.Join(cfg.StateDir, "update-backup")} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s was not cleaned: %v", path, err)
		}
	}
	logged, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(logged), "restart argus-agent.service") {
		t.Fatalf("restart was not invoked: %v %s", err, logged)
	}
}

func TestWatchdogRollsBackWhenHeartbeatConfirmationTimesOut(t *testing.T) {
	cfg, _, old, script, fakeBin := watchdogFixture(t)
	counter := filepath.Join(t.TempDir(), "clock")
	if err := os.WriteFile(counter, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, fakeBin, "date", "#!/bin/sh\ncat \"$FAKE_TIME_FILE\"\n")
	writeExecutable(t, fakeBin, "sleep", "#!/bin/sh\nv=$(cat \"$FAKE_TIME_FILE\"); printf '%s\\n' $((v+10)) > \"$FAKE_TIME_FILE\"\n")
	logPath := filepath.Join(t.TempDir(), "systemctl.log")
	cmd := exec.Command("/bin/sh", script)
	cmd.Env = append(os.Environ(), "PATH="+fakeBin+":"+os.Getenv("PATH"), "SYSTEMCTL_LOG="+logPath, "FAKE_TIME_FILE="+counter)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("rollback watchdog failed: %v: %s", err, output)
	}
	for path, want := range map[string][]byte{cfg.BinaryPath: old.agent, cfg.UnitPath: old.service, cfg.CAPath: old.ca} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s was not restored: %v", path, err)
		}
	}
	if _, err := os.Stat(filepath.Join(cfg.StateDir, "rollback-complete")); err != nil {
		t.Fatalf("rollback marker missing: %v", err)
	}
	for _, path := range []string{filepath.Join(cfg.StateDir, "update-staging"), filepath.Join(cfg.StateDir, "update-backup")} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s was not cleaned: %v", path, err)
		}
	}
}
