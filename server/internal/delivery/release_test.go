package delivery

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gtese/argus/server/internal/store"
	"golang.org/x/crypto/ssh"
)

func writeSignedRelease(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	agent := []byte("agent-binary")
	service := []byte("[Unit]\n")
	ca := []byte("ca-cert")
	digest := func(data []byte) string {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
	release := Release{
		Version: "0.2.0", OS: "linux", Arch: "amd64", PublishedAt: time.Now().UTC(),
		AgentSHA256: digest(agent), ServiceSHA256: digest(service), CASHA256: digest(ca),
	}
	manifest, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(private, manifest)
	for name, data := range map[string][]byte{
		"manifest.json": manifest, "manifest.sig": []byte(base64.StdEncoding.EncodeToString(signature)),
		"argus-agent": agent, "argus-agent.service": service, "tri.local_ca.crt": ca,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, base64.StdEncoding.EncodeToString(public)
}

func TestLoadReleaseVerifiesSignatureAndAllHashes(t *testing.T) {
	dir, public := writeSignedRelease(t)
	pkg, err := LoadRelease(dir, public)
	if err != nil {
		t.Fatal(err)
	}
	if pkg.Release.Version != "0.2.0" || string(pkg.Agent) != "agent-binary" {
		t.Fatalf("unexpected package: %#v", pkg.Release)
	}
	if len(pkg.Manifest) == 0 || pkg.SignatureBase64 == "" {
		t.Fatal("verified manifest and detached signature were not retained")
	}
	publicKey, err := base64.StdEncoding.DecodeString(public)
	if err != nil {
		t.Fatal(err)
	}
	if string(pkg.ReleasePublicKey) != hex.EncodeToString(publicKey)+"\n" {
		t.Fatalf("release trust anchor was not retained in canonical form: %q", pkg.ReleasePublicKey)
	}
	if data, ok := pkg.Artifact("argus-agent"); !ok || string(data) != "agent-binary" {
		t.Fatalf("Artifact(argus-agent) = %q, %v", data, ok)
	}
	for _, name := range []string{"", "../manifest.json", "manifest.json", "argus-agent/../../x"} {
		if _, ok := pkg.Artifact(name); ok {
			t.Fatalf("Artifact(%q) unexpectedly allowed", name)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "argus-agent"), []byte("tampered-binary"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRelease(dir, public); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("tampered release error = %v", err)
	}
}

func TestLoadReleaseRejectsInvalidVersionIdentifier(t *testing.T) {
	dir := t.TempDir()
	agent, service, ca := []byte("agent"), []byte("service"), []byte("ca")
	digest := func(data []byte) string {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
	release := Release{
		Version: "../../0.2.0", OS: "linux", Arch: "amd64", PublishedAt: time.Now().UTC(),
		AgentSHA256: digest(agent), ServiceSHA256: digest(service), CASHA256: digest(ca),
	}
	manifest, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"manifest.json": manifest,
		"manifest.sig":  []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(private, manifest))),
		"argus-agent":   agent, "argus-agent.service": service, "tri.local_ca.crt": ca,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := LoadRelease(dir, base64.StdEncoding.EncodeToString(public)); err == nil {
		t.Fatal("LoadRelease accepted an unsafe version identifier")
	}
}

func TestSignReleaseProducesVerifiableManifest(t *testing.T) {
	dir := t.TempDir()
	for name, data := range map[string][]byte{
		"argus-agent":         []byte("agent"),
		"argus-agent.service": []byte("service"),
		"tri.local_ca.crt":    []byte("ca"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	if err := SignRelease(dir, "0.2.1", hex.EncodeToString(seed)); err != nil {
		t.Fatal(err)
	}
	public := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if _, err := LoadRelease(dir, base64.StdEncoding.EncodeToString(public)); err != nil {
		t.Fatal(err)
	}
}

func TestSSHDeployerRejectsHostKeyMismatchWithoutLeakingPassword(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverConfig := &ssh.ServerConfig{NoClientAuth: true}
	serverConfig.AddHostKey(signer)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		serverConn, _, _, _ := ssh.NewServerConn(conn, serverConfig)
		if serverConn != nil {
			_ = serverConn.Close()
		}
	}()
	host, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	deployer := &SSHDeployer{ConnectTimeout: time.Second}
	secret := "NeverPrintThisPassword"
	_, err = deployer.connect(context.Background(), store.DeploymentJob{
		Host: host, Port: port, Username: "deploy",
		ExpectedHostKeyFP: "SHA256:wrong-fingerprint",
	}, Credential{AuthType: "password", Secret: []byte(secret)})
	if err == nil {
		t.Fatal("host key mismatch was accepted")
	}
	if !strings.Contains(err.Error(), "host key") || strings.Contains(err.Error(), secret) {
		t.Fatalf("unsafe error = %q", err.Error())
	}
}
