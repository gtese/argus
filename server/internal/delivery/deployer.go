package delivery

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/gtese/argus/server/internal/store"
	"golang.org/x/crypto/ssh"
)

type Credential struct {
	Host         string
	Port         int
	Username     string
	AuthType     string
	Secret       []byte
	Passphrase   []byte
	SudoMode     string
	SudoPassword []byte
}

func (c *Credential) Clear() {
	zero(c.Secret)
	zero(c.Passphrase)
	zero(c.SudoPassword)
}

type Deployer interface {
	Deploy(context.Context, store.DeploymentJob, Credential, string) (string, error)
}

type SSHDeployer struct {
	Package        *Package
	Store          store.Store
	EnrollmentURL  string
	ConnectTimeout time.Duration
	ActivationWait time.Duration
	SessionTimeout time.Duration
	Now            func() time.Time
}

var enrolledDevicePattern = regexp.MustCompile(`enrolled device\s+([0-9a-fA-F-]{36})`)
var deployIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

const defaultActivationWait = 60 * time.Second

func (d *SSHDeployer) Deploy(ctx context.Context, job store.DeploymentJob, credential Credential, enrollmentToken string) (deviceID string, retErr error) {
	defer credential.Clear()
	if d.Package == nil {
		return "", errors.New("signed agent release is not configured")
	}
	if !deployIDPattern.MatchString(job.ID) {
		return "", errors.New("deployment id is invalid")
	}
	if d.Store == nil {
		return "", errors.New("deployment store is not configured")
	}
	defer func() {
		if retErr == nil || deviceID == "" {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := d.Store.DeleteDevice(cleanupCtx, deviceID); err != nil && !errors.Is(err, store.ErrNotFound) {
			retErr = errors.Join(retErr, fmt.Errorf("remove failed enrollment: %w", err))
		}
	}()
	client, err := d.connect(ctx, job, credential)
	if err != nil {
		return "", err
	}
	defer client.Close()
	stopCancellation := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stopCancellation()
	stage := "/tmp/argus-deploy-" + job.ID
	stageTransferred := false
	defer func() {
		if !stageTransferred {
			d.cleanupStage(job, credential, stage)
		}
	}()
	if _, err := d.run(ctx, client, "umask 077; mkdir -p "+shellQuote(stage)+"; chmod 0700 "+shellQuote(stage)); err != nil {
		return "", fmt.Errorf("prepare staging directory: %w", err)
	}
	files := []struct {
		name string
		data []byte
		mode string
	}{
		{"argus-agent", d.Package.Agent, "0600"},
		{"argus-agent.service", d.Package.Service, "0600"},
		{"tri.local_ca.crt", d.Package.CACert, "0600"},
		{"enrollment-token", []byte(enrollmentToken), "0600"},
	}
	for _, file := range files {
		if err := uploadFile(ctx, client, stage+"/"+file.name, file.data, d.sessionTimeout()); err != nil {
			return "", fmt.Errorf("upload %s: %w", file.name, err)
		}
		_ = file
	}
	installOutput, err := d.runSudo(ctx, client, d.rootInstallScript(job.ID, stage), credential)
	if err != nil {
		return "", fmt.Errorf("install and enroll agent: %w", err)
	}
	stageTransferred = true
	match := enrolledDevicePattern.FindStringSubmatch(installOutput)
	if len(match) != 2 {
		return "", errors.New("installer did not return an enrolled device id")
	}
	deviceID = match[1]
	now := d.now()
	wait := d.activationWait()
	deadline := now.Add(wait)
	for {
		device, getErr := d.Store.GetDevice(ctx, deviceID)
		if getErr == nil && device.LastSeenAt != nil {
			d.cleanupBackup(client, job.ID, credential)
			return device.ID, nil
		}
		if d.now().After(deadline) {
			d.rollback(job, credential)
			return deviceID, errors.New("agent enrolled but did not report a heartbeat before timeout")
		}
		select {
		case <-ctx.Done():
			d.rollback(job, credential)
			return deviceID, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func (d *SSHDeployer) activationWait() time.Duration {
	if d.ActivationWait > 0 {
		return d.ActivationWait
	}
	return defaultActivationWait
}

func (d *SSHDeployer) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *SSHDeployer) sessionTimeout() time.Duration {
	if d.SessionTimeout > 0 {
		return d.SessionTimeout
	}
	return 2 * time.Minute
}

func (d *SSHDeployer) run(ctx context.Context, client *ssh.Client, command string) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()
	callCtx, cancel := context.WithTimeout(ctx, d.sessionTimeout())
	defer cancel()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-callCtx.Done():
			_ = session.Close()
		case <-done:
		}
	}()
	output, err := session.CombinedOutput(command)
	if err != nil {
		if callCtx.Err() != nil {
			return string(output), callCtx.Err()
		}
		return string(output), errors.New("remote command failed")
	}
	return string(output), nil
}

func (d *SSHDeployer) rootInstallScript(jobID, stage string) string {
	backup := "/var/lib/argus-deploy-backup/" + jobID
	rollback := rollbackBody(backup)
	return `set -Eeuo pipefail
umask 077
stage='` + stage + `'
private="$(mktemp -d /var/tmp/argus-deploy-stage.XXXXXX)"
backup='` + backup + `'
success=0
` + rollback + `
on_exit() {
  status=$?
  rm -rf -- "$private"
  if [ "$success" -ne 1 ]; then rollback || true; fi
  exit "$status"
}
trap on_exit EXIT
[ -d "$stage" ] && [ ! -L "$stage" ]
for name in argus-agent argus-agent.service tri.local_ca.crt enrollment-token; do
  mv -f -- "$stage/$name" "$private/source-$name"
  [ -f "$private/source-$name" ] && [ ! -L "$private/source-$name" ]
  cp --reflink=never -- "$private/source-$name" "$private/$name"
  chown root:root "$private/$name"
done
chmod 0600 "$private"/*
rm -rf -- "$stage"
(cd "$private" && printf '%s  argus-agent\n' '` + d.Package.Release.AgentSHA256 + `' | sha256sum -c -)
(cd "$private" && printf '%s  argus-agent.service\n' '` + d.Package.Release.ServiceSHA256 + `' | sha256sum -c -)
(cd "$private" && printf '%s  tri.local_ca.crt\n' '` + d.Package.Release.CASHA256 + `' | sha256sum -c -)
install -d -m 0700 /var/lib/argus-deploy-backup
rm -rf -- "$backup"
install -d -m 0700 "$backup"
[ ! -f /usr/local/bin/argus-agent ] || cp -a /usr/local/bin/argus-agent "$backup/argus-agent"
[ ! -f /etc/systemd/system/argus-agent.service ] || cp -a /etc/systemd/system/argus-agent.service "$backup/argus-agent.service"
[ ! -f /etc/pki/ca-trust/source/anchors/argus-tri-ca.crt ] || cp -a /etc/pki/ca-trust/source/anchors/argus-tri-ca.crt "$backup/tri.local_ca.crt"
systemctl is-active --quiet argus-agent && touch "$backup/was-active" || true
systemctl is-enabled --quiet argus-agent && touch "$backup/was-enabled" || true
install -m 0755 "$private/argus-agent" /usr/local/bin/.argus-agent.new
chown root:root /usr/local/bin/.argus-agent.new
mv -f /usr/local/bin/.argus-agent.new /usr/local/bin/argus-agent
install -m 0644 "$private/argus-agent.service" /etc/systemd/system/.argus-agent.service.new
chown root:root /etc/systemd/system/.argus-agent.service.new
mv -f /etc/systemd/system/.argus-agent.service.new /etc/systemd/system/argus-agent.service
install -d -m 0755 /etc/pki/ca-trust/source/anchors
install -m 0644 "$private/tri.local_ca.crt" /etc/pki/ca-trust/source/anchors/argus-tri-ca.crt
update-ca-trust extract
systemctl daemon-reload
/usr/local/bin/argus-agent enroll --server https://sec.tri.local --ca-file /etc/pki/ca-trust/source/anchors/argus-tri-ca.crt --token-file "$private/enrollment-token" --state-dir /var/lib/argus-agent
systemctl enable --now argus-agent
success=1
`
}

func rollbackBody(backup string) string {
	return `rollback() {
  set +e
  if [ -f "$backup/argus-agent" ]; then
    install -m 0755 "$backup/argus-agent" /usr/local/bin/.argus-agent.rollback
    mv -f /usr/local/bin/.argus-agent.rollback /usr/local/bin/argus-agent
  else
    rm -f /usr/local/bin/argus-agent /usr/local/bin/.argus-agent.new
  fi
  if [ -f "$backup/argus-agent.service" ]; then
    install -m 0644 "$backup/argus-agent.service" /etc/systemd/system/.argus-agent.service.rollback
    mv -f /etc/systemd/system/.argus-agent.service.rollback /etc/systemd/system/argus-agent.service
  else
    rm -f /etc/systemd/system/argus-agent.service /etc/systemd/system/.argus-agent.service.new
  fi
  if [ -f "$backup/tri.local_ca.crt" ]; then
    install -m 0644 "$backup/tri.local_ca.crt" /etc/pki/ca-trust/source/anchors/argus-tri-ca.crt
  else
    rm -f /etc/pki/ca-trust/source/anchors/argus-tri-ca.crt
  fi
  update-ca-trust extract >/dev/null 2>&1
  systemctl daemon-reload >/dev/null 2>&1
  if [ -f "$backup/argus-agent" ]; then
    if [ -f "$backup/was-enabled" ]; then systemctl enable argus-agent >/dev/null 2>&1; else systemctl disable argus-agent >/dev/null 2>&1; fi
    if [ -f "$backup/was-active" ]; then systemctl restart argus-agent >/dev/null 2>&1; else systemctl stop argus-agent >/dev/null 2>&1; fi
  else
    systemctl disable --now argus-agent >/dev/null 2>&1
  fi
  rm -rf -- "$backup"
  set -e
}`
}

func (d *SSHDeployer) rollback(job store.DeploymentJob, credential Credential) {
	backup := "/var/lib/argus-deploy-backup/" + job.ID
	script := "set -Eeuo pipefail\nbackup='" + backup + "'\n" + rollbackBody(backup) +
		"\n[ ! -d \"$backup\" ] || { [ ! -L \"$backup\" ] && rollback; }"
	ctx, cancel := context.WithTimeout(context.Background(), d.sessionTimeout())
	defer cancel()
	client, err := d.connect(ctx, job, credential)
	if err != nil {
		return
	}
	defer client.Close()
	_, _ = d.runSudo(ctx, client, script, credential)
}

func (d *SSHDeployer) cleanupBackup(client *ssh.Client, jobID string, credential Credential) {
	backup := "/var/lib/argus-deploy-backup/" + jobID
	script := "set -eu\nbackup='" + backup + "'\n[ ! -d \"$backup\" ] || { [ ! -L \"$backup\" ] && rm -rf -- \"$backup\"; }"
	ctx, cancel := context.WithTimeout(context.Background(), d.sessionTimeout())
	defer cancel()
	_, _ = d.runSudo(ctx, client, script, credential)
}

func (d *SSHDeployer) cleanupStage(job store.DeploymentJob, credential Credential, stage string) {
	ctx, cancel := context.WithTimeout(context.Background(), d.sessionTimeout())
	defer cancel()
	client, err := d.connect(ctx, job, credential)
	if err != nil {
		return
	}
	defer client.Close()
	_, _ = d.run(ctx, client, "rm -rf -- "+shellQuote(stage))
}

func (d *SSHDeployer) connect(ctx context.Context, job store.DeploymentJob, credential Credential) (*ssh.Client, error) {
	if strings.TrimSpace(job.ExpectedHostKeyFP) == "" {
		return nil, errors.New("confirmed SSH host key fingerprint is required")
	}
	auth, err := authMethods(credential)
	if err != nil {
		return nil, err
	}
	timeout := d.ConnectTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	target := net.JoinHostPort(job.Host, fmt.Sprint(job.Port))
	raw, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, fmt.Errorf("connect SSH target: %w", err)
	}
	_ = raw.SetDeadline(time.Now().Add(timeout))
	stopHandshakeCancel := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stopHandshakeCancel()
	hostKeyOK := false
	config := &ssh.ClientConfig{
		User: job.Username,
		Auth: auth,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			actual := ssh.FingerprintSHA256(key)
			if subtle.ConstantTimeCompare([]byte(actual), []byte(job.ExpectedHostKeyFP)) != 1 {
				return errors.New("SSH host key fingerprint does not match confirmed scan result")
			}
			hostKeyOK = true
			return nil
		},
		Timeout: timeout,
	}
	config.Ciphers = []string{
		ssh.CipherAES256GCM, ssh.CipherAES128GCM,
		ssh.CipherChaCha20Poly1305, ssh.CipherAES256CTR, ssh.CipherAES128CTR,
	}
	connection, channels, requests, err := ssh.NewClientConn(raw, target, config)
	if err != nil {
		_ = raw.Close()
		if !hostKeyOK && strings.Contains(err.Error(), "host key") {
			return nil, errors.New("SSH host key verification failed; deployment aborted before authentication")
		}
		return nil, fmt.Errorf("SSH handshake or authentication failed")
	}
	_ = raw.SetDeadline(time.Time{})
	return ssh.NewClient(connection, channels, requests), nil
}

func authMethods(c Credential) ([]ssh.AuthMethod, error) {
	switch c.AuthType {
	case "password":
		if len(c.Secret) == 0 {
			return nil, errors.New("SSH password is required")
		}
		return []ssh.AuthMethod{ssh.Password(string(c.Secret))}, nil
	case "private_key":
		var signer ssh.Signer
		var err error
		keyMaterial := c.Secret
		passphrase := c.Passphrase
		if index := bytes.IndexByte(keyMaterial, 0); index >= 0 {
			passphrase = keyMaterial[index+1:]
			keyMaterial = keyMaterial[:index]
		}
		if len(passphrase) > 0 {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(keyMaterial, passphrase)
		} else {
			signer, err = ssh.ParsePrivateKey(keyMaterial)
		}
		if err != nil {
			return nil, errors.New("SSH private key or passphrase is invalid")
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	default:
		return nil, errors.New("auth_type must be password or private_key")
	}
}

func uploadFile(ctx context.Context, client *ssh.Client, path string, data []byte, timeout time.Duration) error {
	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-callCtx.Done():
			_ = session.Close()
		case <-done:
		}
	}()
	session.Stdin = bytes.NewReader(data)
	if err := session.Run("umask 077; cat > " + shellQuote(path)); err != nil {
		if callCtx.Err() != nil {
			return callCtx.Err()
		}
		return errors.New("remote file upload failed")
	}
	return nil
}

func (d *SSHDeployer) runSudo(ctx context.Context, client *ssh.Client, script string, credential Credential) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()
	var stdin bytes.Buffer
	defer zero(stdin.Bytes())
	callCtx, cancel := context.WithTimeout(ctx, d.sessionTimeout())
	defer cancel()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-callCtx.Done():
			_ = session.Close()
		case <-done:
		}
	}()
	encoded := base64.StdEncoding.EncodeToString([]byte(script))
	inner := "printf '%s' " + shellQuote(encoded) + " | base64 -d | bash -s"
	command := "sudo -n bash -c " + shellQuote(inner)
	switch credential.SudoMode {
	case "same_password":
		command = "sudo -S -p '' bash -c " + shellQuote(inner)
		stdin.Write(credential.Secret)
		stdin.WriteByte('\n')
	case "sudo_password":
		command = "sudo -S -p '' bash -c " + shellQuote(inner)
		stdin.Write(credential.SudoPassword)
		stdin.WriteByte('\n')
	case "nopasswd":
	default:
		return "", errors.New("invalid sudo_mode")
	}
	session.Stdin = &stdin
	output, err := session.CombinedOutput(command)
	if err != nil {
		if callCtx.Err() != nil {
			return "", callCtx.Err()
		}
		return "", errors.New("remote privileged command failed")
	}
	return string(output), nil
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func zero(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
