package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gtese/argus/agent/internal/agent"
	"github.com/gtese/argus/agent/internal/behavior"
	"github.com/gtese/argus/agent/internal/content"
	"github.com/gtese/argus/agent/internal/enroll"
	"github.com/gtese/argus/agent/internal/inventory"
	"github.com/gtese/argus/agent/internal/state"
)

var Version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "enroll":
		err = runEnroll(os.Args[2:])
	case "run":
		err = runAgent(os.Args[2:])
	case "version":
		fmt.Println(Version)
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "argus-agent:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: argus-agent <enroll|run|version> [flags]")
}

func runEnroll(args []string) error {
	flags := flag.NewFlagSet("enroll", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	serverURL := flags.String("server", "https://sec.tri.local", "Argus enrollment server URL")
	token := flags.String("token", "", "one-time enrollment token")
	tokenFile := flags.String("token-file", "", "file containing the one-time enrollment token")
	stateDir := flags.String("state-dir", "/var/lib/argus-agent", "local state directory")
	hostnameOverride := flags.String("hostname", "", "override hostname")
	ipOverride := flags.String("ip", "", "override primary IP")
	caFile := flags.String("ca-file", "", "optional enrollment server CA certificate")
	if err := flags.Parse(args); err != nil {
		return err
	}
	enrollmentToken, err := readEnrollmentToken(*token, *tokenFile)
	if err != nil {
		return err
	}
	hostname := *hostnameOverride
	if hostname == "" {
		var err error
		hostname, err = os.Hostname()
		if err != nil {
			return fmt.Errorf("read hostname: %w", err)
		}
	}
	ip := *ipOverride
	if ip == "" {
		target, err := serverTarget(*serverURL, "443")
		if err != nil {
			return err
		}
		ip, err = inventory.PrimaryIPForTarget(target)
		if err != nil {
			return err
		}
	}
	client, err := enrollmentClient(*caFile)
	if err != nil {
		return err
	}
	result, err := (enroll.Enroller{
		ServerURL: *serverURL,
		Version:   Version,
		Client:    client,
	}).Enroll(context.Background(), enrollmentToken, hostname, ip)
	if err != nil {
		return err
	}
	store := state.New(*stateDir)
	if err := store.SaveEnrollment(result.DeviceID, result.PrivateKey, result.CertPEM, result.CAPEM); err != nil {
		return err
	}
	fmt.Printf("enrolled device %s in %s\n", result.DeviceID, *stateDir)
	return nil
}

func runAgent(args []string) error {
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	serverURL := flags.String("server", "https://sec.tri.local:8443", "Argus mTLS event server URL")
	serverCA := flags.String("server-ca", "", "optional CA certificate used to verify the Argus server certificate")
	stateDir := flags.String("state-dir", "/var/lib/argus-agent", "local state directory")
	interval := flags.Duration("interval", time.Minute, "inventory interval")
	behaviorInterval := flags.Duration("behavior-interval", behavior.DefaultPollInterval, "session/process/network polling interval")
	proxyIP := flags.String("proxy-ip", "172.16.10.253", "AI proxy IP used to mark via_proxy connections")
	contentEnabled := flags.Bool("content-enabled", true, "enabled bounded plaintext DLP capture for supported tools")
	libsslPath := flags.String("libssl-path", "", "optional path to OpenSSL libssl used by the content sensor")
	fingerprintBundle := flags.String("fingerprint-bundle", "", "optional signed digest-only fingerprint bundle")
	fingerprintPublicKey := flags.String("fingerprint-public-key", "", "Ed25519 public key for the fingerprint bundle")
	hostnameOverride := flags.String("hostname", "", "override hostname")
	ipOverride := flags.String("ip", "", "override primary IP")
	once := flags.Bool("once", false, "send one batch and exit")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *interval < time.Second {
		return errors.New("--interval must be at least 1s")
	}
	if *behaviorInterval < time.Second {
		return errors.New("--behavior-interval must be at least 1s")
	}
	store := state.New(*stateDir)
	enrollment, err := store.LoadEnrollment()
	if err != nil {
		return err
	}
	httpClient, err := agent.NewMTLSClient(enrollment, *serverCA, 20*time.Second)
	if err != nil {
		return err
	}
	hostname := *hostnameOverride
	if hostname == "" {
		hostname, err = os.Hostname()
		if err != nil {
			return fmt.Errorf("read hostname: %w", err)
		}
	}
	ip := *ipOverride
	if ip == "" {
		target, err := serverTarget(*serverURL, "8443")
		if err != nil {
			return err
		}
		ip, err = inventory.PrimaryIPForTarget(target)
		if err != nil {
			return err
		}
	}
	collector := inventory.NewCollector()
	collector.Hostname = hostname
	collector.IP = ip
	behaviorCollector := behavior.NewLinuxCollector(behavior.LinuxOptions{
		PollInterval: *behaviorInterval,
		ProxyIP:      *proxyIP,
		EmitInitial:  *once,
	})
	var contentCollector behavior.Collector
	if *contentEnabled {
		scanner, err := buildContentScanner(*fingerprintBundle, *fingerprintPublicKey)
		if err != nil {
			return err
		}
		contentCollector = content.NewCollector(scanner, content.CollectorOptions{
			LibraryPath: *libsslPath,
			ProxyIP:     *proxyIP,
		})
	}
	runner := &agent.Runner{
		Store:     store,
		Collector: collector,
		Behavior:  behaviorCollector,
		Content:   contentCollector,
		Sender:    agent.Uploader{ServerURL: *serverURL, Client: httpClient},
		Options: agent.RunOptions{
			DeviceID:     enrollment.DeviceID,
			AgentVersion: Version,
			Interval:     *interval,
			Key:          enrollment.PrivateKey,
			Now:          time.Now,
		},
	}
	if *once {
		_, err := runner.SendOnce(context.Background())
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runner.Run(ctx)
}

func buildContentScanner(bundlePath, publicKeyPath string) (*content.Scanner, error) {
	key := make([]byte, 32)
	var fingerprints []content.Fingerprint
	if bundlePath != "" {
		if publicKeyPath == "" {
			return nil, errors.New("--fingerprint-public-key is required with --fingerprint-bundle")
		}
		rawKey, err := os.ReadFile(publicKeyPath)
		if err != nil {
			return nil, fmt.Errorf("read fingerprint public key: %w", err)
		}
		decodedKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(rawKey)))
		if err != nil || len(decodedKey) != ed25519.PublicKeySize {
			return nil, errors.New("fingerprint public key must be base64-encoded Ed25519 key")
		}
		bundle, err := content.LoadSignedBundle(bundlePath, ed25519.PublicKey(decodedKey))
		if err != nil {
			return nil, err
		}
		key = bundle.HMACKey
		fingerprints = bundle.Entries
	} else if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate content evidence key: %w", err)
	}
	return content.NewScanner(content.ScannerOptions{HMACKey: key, Fingerprints: fingerprints})
}

func readEnrollmentToken(token, tokenFile string) (string, error) {
	if token != "" && tokenFile != "" {
		return "", errors.New("use either --token or --token-file, not both")
	}
	if tokenFile != "" {
		info, err := os.Lstat(tokenFile)
		if err != nil {
			return "", fmt.Errorf("stat token file: %w", err)
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			return "", errors.New("token file must be a regular file with no group or other permissions")
		}
		if info.Size() > 4096 {
			return "", errors.New("token file is too large")
		}
		raw, err := os.ReadFile(tokenFile)
		if err != nil {
			return "", fmt.Errorf("read token file: %w", err)
		}
		token = strings.TrimSpace(string(raw))
	} else if token == "" {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4097))
		if err != nil {
			return "", fmt.Errorf("read token from stdin: %w", err)
		}
		if len(raw) > 4096 {
			return "", errors.New("stdin token is too large")
		}
		token = strings.TrimSpace(string(raw))
	}
	if token == "" {
		return "", errors.New("enrollment token is required via --token, --token-file, or stdin")
	}
	return token, nil
}

func enrollmentClient(caFile string) (*http.Client, error) {
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true,
	}
	if caFile != "" {
		raw, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(raw) {
			return nil, errors.New("CA file does not contain a PEM certificate")
		}
		transport.TLSClientConfig.RootCAs = roots
	}
	return &http.Client{Transport: transport, Timeout: 20 * time.Second}, nil
}

func serverTarget(rawURL, defaultPort string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Hostname() == "" {
		return "", errors.New("invalid server URL")
	}
	port := parsed.Port()
	if port == "" {
		port = defaultPort
	}
	return net.JoinHostPort(parsed.Hostname(), port), nil
}
