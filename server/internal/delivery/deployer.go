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
	Now            func() time.Time
}

var enrolledDevicePattern = regexp.MustCompile(`enrolled device\s+([0-9a-fA-F-]{36})`)

func (d *SSHDeployer) Deploy(ctx context.Context, job store.DeploymentJob, credential Credential, enrollmentToken string) (deviceID string, retErr error) {
	defer credential.Clear()
	if d.Package == nil {
		return "", errors.New("signed agent release is not configured")
	}
	if d.Store == nil {
		return "", errors.New("deployment store is not configured")
	}
	client, err := d.connect(ctx, job, credential)
	if err != nil {
		return "", err
	}
	defer client.Close()
	stage := "/tmp/argus-deploy-" + job.ID
	run := func(command string) (string, error) {
		session, sessionErr := client.NewSession()
		if sessionErr != nil {
			return "", sessionErr
		}
		defer session.Close()
		output, runErr := session.CombinedOutput(command)
		return string(output), runErr
	}
	if _, err := run("umask 077; mkdir -p " + shellQuote(stage) + "; chmod 0700 " + shellQuote(stage)); err != nil {
		return "", fmt.Errorf("prepare staging directory: %w", err)
	}
	defer func() {
		_, _ = run("find " + shellQuote(stage) + " -type f -delete 2>/dev/null; rmdir " + shellQuote(stage) + " 2>/dev/null || true")
	}()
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
		if err := uploadFile(client, stage+"/"+file.name, file.data); err != nil {
			return "", fmt.Errorf("upload %s: %w", file.name, err)
		}
		_ = file
	}
	verifyScript := "set -eu\ncd " + shellQuote(stage) + "\n" +
		"printf '%s  argus-agent\\n' " + shellQuote(d.Package.Release.AgentSHA256) + " | sha256sum -c -\n" +
		"printf '%s  argus-agent.service\\n' " + shellQuote(d.Package.Release.ServiceSHA256) + " | sha256sum -c -\n" +
		"printf '%s  tri.local_ca.crt\\n' " + shellQuote(d.Package.Release.CASHA256) + " | sha256sum -c -\n"
	if _, err := run(verifyScript); err != nil {
		return "", errors.New("release hash verification failed on target")
	}
	installScript := `set -eu
install -m 0755 ` + shellQuote(stage+"/argus-agent") + ` /usr/local/bin/.argus-agent.new
chown root:root /usr/local/bin/.argus-agent.new
mv -f /usr/local/bin/.argus-agent.new /usr/local/bin/argus-agent
install -m 0644 ` + shellQuote(stage+"/argus-agent.service") + ` /etc/systemd/system/argus-agent.service
install -d -m 0755 /etc/pki/ca-trust/source/anchors
install -m 0644 ` + shellQuote(stage+"/tri.local_ca.crt") + ` /etc/pki/ca-trust/source/anchors/argus-tri-ca.crt
update-ca-trust extract
systemctl daemon-reload
`
	if _, err := d.runSudo(ctx, client, installScript, credential); err != nil {
		return "", fmt.Errorf("install agent: %w", err)
	}
	enrollCommand := `/usr/local/bin/argus-agent enroll --server https://sec.tri.local --ca-file /etc/pki/ca-trust/source/anchors/argus-tri-ca.crt --token-file ` + shellQuote(stage+"/enrollment-token") + ` --state-dir /var/lib/argus-agent`
	enrollOutput, err := d.runSudo(ctx, client, enrollCommand+"\n", credential)
	if err != nil {
		return "", fmt.Errorf("enroll agent: %w", err)
	}
	match := enrolledDevicePattern.FindStringSubmatch(enrollOutput)
	if len(match) != 2 {
		return "", errors.New("agent enrollment did not return a device id")
	}
	deviceID = match[1]
	startScript := "set -eu\nsystemctl enable --now argus-agent\n"
	if _, err := d.runSudo(ctx, client, startScript, credential); err != nil {
		return "", fmt.Errorf("start agent service: %w", err)
	}
	cleanup := "find " + shellQuote(stage) + " -type f -delete; rmdir " + shellQuote(stage) + " 2>/dev/null || true\n"
	_, _ = d.runSudo(ctx, client, cleanup, credential)
	deadline := time.Now().Add(d.ActivationWait)
	if deadline.IsZero() || d.ActivationWait <= 0 {
		deadline = time.Now().Add(30 * time.Second)
	}
	for {
		device, getErr := d.Store.GetDevice(ctx, deviceID)
		if getErr == nil && device.LastSeenAt != nil {
			return device.ID, nil
		}
		if time.Now().After(deadline) {
			return deviceID, errors.New("agent enrolled but did not report a heartbeat before timeout")
		}
		select {
		case <-ctx.Done():
			return deviceID, ctx.Err()
		case <-time.After(time.Second):
		}
	}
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

func uploadFile(client *ssh.Client, path string, data []byte) error {
	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	session.Stdin = bytes.NewReader(data)
	if err := session.Run("umask 077; cat > " + shellQuote(path)); err != nil {
		return errors.New("remote file upload failed")
	}
	return nil
}

func (d *SSHDeployer) runSudo(_ context.Context, client *ssh.Client, script string, credential Credential) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()
	var stdin bytes.Buffer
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
