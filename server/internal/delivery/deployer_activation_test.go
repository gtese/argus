package delivery

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/store"
	"golang.org/x/crypto/ssh"
)

type activationTestStore struct {
	*store.MemoryStore
	mu            sync.Mutex
	activate      bool
	activateAfter int
	gets          int
	historical    *time.Time
	activatedVer  string
}

func (s *activationTestStore) GetDevice(ctx context.Context, id string) (store.Device, error) {
	device, err := s.MemoryStore.GetDevice(ctx, id)
	if err != nil {
		return store.Device{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activate {
		s.gets++
		if s.gets >= s.activateAfter {
			now := time.Now().UTC()
			device.LastSeenAt = &now
			if s.activatedVer != "" {
				device.AgentVersion = s.activatedVer
			}
		}
	}
	if s.historical != nil {
		value := *s.historical
		device.LastSeenAt = &value
	}
	return device, nil
}

func startDeployTestSSH(t *testing.T, enrolledDeviceID string) (string, int, string) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			return nil, nil
		},
	}
	serverConfig.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				serverConn, channels, requests, handshakeErr := ssh.NewServerConn(conn, serverConfig)
				if handshakeErr != nil {
					return
				}
				defer serverConn.Close()
				go ssh.DiscardRequests(requests)
				for newChannel := range channels {
					if newChannel.ChannelType() != "session" {
						_ = newChannel.Reject(ssh.UnknownChannelType, "session required")
						continue
					}
					channel, channelRequests, acceptErr := newChannel.Accept()
					if acceptErr != nil {
						continue
					}
					go completeDeploySession(channel, channelRequests, enrolledDeviceID)
				}
			}()
		}
	}()
	host, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	return host, port, ssh.FingerprintSHA256(signer.PublicKey())
}

func completeDeploySession(channel ssh.Channel, requests <-chan *ssh.Request, enrolledDeviceID string) {
	defer channel.Close()
	for request := range requests {
		if request.Type != "exec" {
			_ = request.Reply(false, nil)
			continue
		}
		_ = request.Reply(true, nil)
		_, _ = io.Copy(io.Discard, channel)
		if strings.Contains(string(request.Payload), "sudo -n") {
			_, _ = io.WriteString(channel, "enrolled device "+enrolledDeviceID+" in /var/lib/argus-agent\n")
		}
		var status [4]byte
		binary.BigEndian.PutUint32(status[:], 0)
		_, _ = channel.SendRequest("exit-status", false, status[:])
		return
	}
}

func enrollDeployTestDevice(t *testing.T, repository *store.MemoryStore, deviceID, tokenHash string) {
	t.Helper()
	now := time.Now().UTC()
	if err := repository.CreateEnrollmentToken(context.Background(), store.EnrollmentToken{
		TokenHash: tokenHash, Label: "deployment:test", CreatedBy: "admin", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.EnrollDevice(context.Background(), tokenHash, store.Device{
		ID: deviceID, Hostname: "trivm134.tri.local", IP: "172.16.50.134", AgentVersion: "0.4.3",
		PublicKeyPEM: "key", CertificateFingerprint: "fingerprint", EnrolledAt: now,
	}, now); err != nil {
		t.Fatal(err)
	}
}

func TestDeploymentTimeoutCleansEnrollmentAndRetryLeavesOneDevice(t *testing.T) {
	deviceID := "0190f5be-6c00-7000-8000-000000000134"
	host, port, hostKey := startDeployTestSSH(t, deviceID)
	repository := store.NewMemoryStore()
	enrollDeployTestDevice(t, repository, deviceID, enrollmentTokenHash("enrollment-token-1"))
	wrapped := &activationTestStore{MemoryStore: repository}
	job := store.DeploymentJob{
		ID: "0190f5be-6c00-7000-8000-000000000200", Host: host, Port: port,
		Username: "linyiyao", ExpectedHostKeyFP: hostKey,
	}
	deployer := &SSHDeployer{
		Package: &Package{
			Release: Release{Version: "0.4.4"},
			Agent:   []byte("agent"), Service: []byte("service"), CACert: []byte("ca"),
			ReleasePublicKey: []byte("release-key"),
		},
		Store: wrapped, ConnectTimeout: time.Second, SessionTimeout: time.Second,
		ActivationWait: 20 * time.Millisecond,
	}
	credential := Credential{AuthType: "password", Secret: []byte("test-password"), SudoMode: "nopasswd"}

	returnedID, err := deployer.Deploy(context.Background(), job, credential, "enrollment-token-1")
	if err == nil || !strings.Contains(err.Error(), "did not report a heartbeat") {
		t.Fatalf("first deployment error = %v", err)
	}
	if returnedID != deviceID {
		t.Fatalf("returned device id = %q, want %q", returnedID, deviceID)
	}
	if strings.Contains(err.Error(), "remove failed enrollment") {
		t.Fatalf("failed enrollment was not cleaned up: %v", err)
	}
	if _, getErr := repository.GetDevice(context.Background(), deviceID); !errors.Is(getErr, store.ErrNotFound) {
		t.Fatalf("device remained after failed deployment: %v", getErr)
	}

	// Simulate the operator retrying with a fresh one-time token. The new
	// deployment succeeds and only one device record exists afterwards.
	enrollDeployTestDevice(t, repository, deviceID, enrollmentTokenHash("enrollment-token-2"))
	wrapped.mu.Lock()
	wrapped.activate = true
	wrapped.activateAfter = 1
	wrapped.gets = 0
	wrapped.activatedVer = "0.4.4"
	wrapped.mu.Unlock()
	credential = Credential{AuthType: "password", Secret: []byte("test-password"), SudoMode: "nopasswd"}
	returnedID, err = deployer.Deploy(context.Background(), job, credential, "enrollment-token-2")
	if err != nil || returnedID != deviceID {
		t.Fatalf("retry deployment = %q, %v", returnedID, err)
	}
	devices, err := repository.ListDevices(context.Background())
	if err != nil || len(devices) != 1 || devices[0].ID != deviceID {
		t.Fatalf("devices after retry = %#v, %v", devices, err)
	}
}

func TestDeploymentDoesNotTreatHistoricalHeartbeatAsActivation(t *testing.T) {
	deviceID := "0190f5be-6c00-7000-8000-000000000136"
	host, port, hostKey := startDeployTestSSH(t, deviceID)
	repository := store.NewMemoryStore()
	enrollDeployTestDevice(t, repository, deviceID, enrollmentTokenHash("old-heartbeat-token"))
	historical := time.Now().UTC().Add(-24 * time.Hour)
	wrapped := &activationTestStore{MemoryStore: repository, historical: &historical}
	deployer := &SSHDeployer{
		Package: &Package{
			Release: Release{Version: "0.4.4"},
			Agent:   []byte("agent"), Service: []byte("service"), CACert: []byte("ca"),
			ReleasePublicKey: []byte("release-key"),
		},
		Store: wrapped, ConnectTimeout: time.Second, SessionTimeout: time.Second,
		ActivationWait: 30 * time.Millisecond,
	}
	_, err := deployer.Deploy(context.Background(), store.DeploymentJob{
		ID: "0190f5be-6c00-7000-8000-000000000201", Host: host, Port: port,
		Username: "linyiyao", ExpectedHostKeyFP: hostKey,
	}, Credential{AuthType: "password", Secret: []byte("test-password"), SudoMode: "nopasswd"}, "old-heartbeat-token")
	if err == nil || !strings.Contains(err.Error(), "did not report a heartbeat") {
		t.Fatalf("deployment error = %v, want heartbeat timeout", err)
	}
}

func TestDeploymentDoesNotConfirmOldVersionHeartbeatAsNewActivation(t *testing.T) {
	deviceID := "0190f5be-6c00-7000-8000-000000000137"
	host, port, hostKey := startDeployTestSSH(t, deviceID)
	repository := store.NewMemoryStore()
	enrollDeployTestDevice(t, repository, deviceID, enrollmentTokenHash("old-version-token"))
	wrapped := &activationTestStore{MemoryStore: repository, activate: true, activateAfter: 1}
	deployer := &SSHDeployer{
		Package: &Package{
			Release: Release{Version: "0.4.5"},
			Agent:   []byte("agent"), Service: []byte("service"), CACert: []byte("ca"),
			ReleasePublicKey: []byte("release-key"),
		},
		Store: wrapped, ConnectTimeout: time.Second, SessionTimeout: time.Second,
		ActivationWait: 30 * time.Millisecond,
	}
	_, err := deployer.Deploy(context.Background(), store.DeploymentJob{
		ID: "0190f5be-6c00-7000-8000-000000000202", Host: host, Port: port,
		Username: "linyiyao", ExpectedHostKeyFP: hostKey,
	}, Credential{AuthType: "password", Secret: []byte("test-password"), SudoMode: "nopasswd"}, "old-version-token")
	if err == nil || !strings.Contains(err.Error(), "did not report a heartbeat") {
		t.Fatalf("deployment error = %v, want heartbeat timeout for stale version", err)
	}
}

func TestDeploymentDefaultActivationWaitIsSixtySeconds(t *testing.T) {
	if got := (&SSHDeployer{}).activationWait(); got != 60*time.Second {
		t.Fatalf("default activation wait = %s, want 60s", got)
	}
}

func TestDeploymentCleanupLeavesObservedDeviceIntact(t *testing.T) {
	ctx := context.Background()
	repository := store.NewMemoryStore()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	deviceID := "0190f5be-6c00-7000-8000-000000000135"
	enrollDeployTestDevice(t, repository, deviceID, enrollmentTokenHash("observed-token"))
	event := v1.Event{
		ID: "0190f5be-6c00-7001-8000-000000000135", SchemaVersion: v1.SchemaVersion,
		DeviceID: deviceID, Sequence: 1, CollectedAt: now, ClockTrust: v1.ClockTrustReliable,
		Kind: v1.EventKindClientHeartbeat,
		Host: v1.Host{Hostname: "trivm134.tri.local", IP: "172.16.50.134"},
	}
	hash, err := v1.ChainHash("", []v1.Event{event})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.AcceptBatch(ctx, deviceID, v1.Batch{
		SchemaVersion: v1.SchemaVersion, BatchID: "observed-batch", DeviceID: deviceID,
		BatchHash: hash, Signature: "signature", Events: []v1.Event{event},
	}, now); err != nil {
		t.Fatal(err)
	}
	if err := repository.DeleteDevice(ctx, deviceID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("DeleteDevice(observed) = %v, want ErrConflict", err)
	}
	if _, err := repository.GetDevice(ctx, deviceID); err != nil {
		t.Fatalf("observed device disappeared: %v", err)
	}
}
