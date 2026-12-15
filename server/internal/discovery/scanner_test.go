package discovery

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func testScanner(t *testing.T) *Scanner {
	t.Helper()
	prefix := netip.MustParsePrefix("172.16.50.0/24")
	self := netip.MustParseAddr("172.16.50.110")
	s, err := New(Config{
		AllowedCIDRs: []netip.Prefix{prefix},
		Excluded:     map[netip.Addr]struct{}{self: {}},
		PlatformIP:   self,
		Ports:        []int{22, 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestValidateScopeRequiresRegisteredNarrowCIDR(t *testing.T) {
	s := testScanner(t)
	if _, err := s.ValidateScope("172.16.50.0/24"); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"172.16.51.0/24", "172.16.0.0/16", "10.0.0.0/24", "not-a-cidr"} {
		if _, err := s.ValidateScope(value); err == nil {
			t.Errorf("ValidateScope(%q) succeeded", value)
		}
	}
}

func TestValidateScopeRejectsWiderPrefixThatStartsInsideAllowlist(t *testing.T) {
	s, err := New(Config{AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("172.16.50.0/25")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ValidateScope("172.16.50.0/24"); err == nil {
		t.Fatal("wider /24 scope was accepted by a /25 allowlist")
	}
	if _, err := s.ValidateScope("172.16.50.0/26"); err != nil {
		t.Fatalf("narrower scope rejected: %v", err)
	}
}

func TestScannerAdmitsOnlyOneActiveRun(t *testing.T) {
	s := testScanner(t)
	if !s.TryAcquire() {
		t.Fatal("first scan admission failed")
	}
	if s.TryAcquire() {
		t.Fatal("second concurrent scan was admitted")
	}
	s.Release()
	if !s.TryAcquire() {
		t.Fatal("scan admission was not released")
	}
	s.Release()
}

func TestConnectionLimiterHonorsCancellation(t *testing.T) {
	s, err := New(Config{
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("172.16.50.0/24")},
		RatePerSec:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.waitConnection(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := s.waitConnection(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waitConnection() error = %v, want deadline exceeded", err)
	}
}

func TestAddressesExcludeNetworkBroadcastAndPlatform(t *testing.T) {
	s := testScanner(t)
	addresses := s.addresses(netip.MustParsePrefix("172.16.50.0/24"))
	if len(addresses) != 253 {
		t.Fatalf("len(addresses) = %d, want 253", len(addresses))
	}
	for _, excluded := range []string{"172.16.50.0", "172.16.50.110", "172.16.50.255"} {
		for _, address := range addresses {
			if address.String() == excluded {
				t.Fatalf("excluded address %s was returned", excluded)
			}
		}
	}
}

func TestIdentifySSHReturnsHostKeyWithoutAuthentication(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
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
		serverConn, _, _, handshakeErr := ssh.NewServerConn(conn, serverConfig)
		if handshakeErr == nil {
			_ = serverConn.Close()
		}
	}()
	alg, fingerprint, public := identifySSH(context.Background(), listener.Addr().String(), time.Second)
	if alg != ssh.KeyAlgoED25519 || fingerprint != ssh.FingerprintSHA256(signer.PublicKey()) || public == "" {
		t.Fatalf("identifySSH() = %q %q %q", alg, fingerprint, public)
	}
}
