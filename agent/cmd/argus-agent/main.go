package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gtese/argus/agent/internal/agent"
	"github.com/gtese/argus/agent/internal/behavior"
	"github.com/gtese/argus/agent/internal/browserbridge"
	"github.com/gtese/argus/agent/internal/content"
	"github.com/gtese/argus/agent/internal/enroll"
	"github.com/gtese/argus/agent/internal/identity"
	"github.com/gtese/argus/agent/internal/inventory"
	"github.com/gtese/argus/agent/internal/networkpolicy"
	"github.com/gtese/argus/agent/internal/rdpchannel"
	certrenew "github.com/gtese/argus/agent/internal/renew"
	"github.com/gtese/argus/agent/internal/spool"
	"github.com/gtese/argus/agent/internal/state"
	"github.com/gtese/argus/agent/internal/updater"
	v1 "github.com/gtese/argus/contracts/v1"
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
	store := state.New(*stateDir)
	if store.IsEnrolled() {
		// Check before contacting the platform. Enrollment tokens are single-use,
		// and requesting a new certificate only to fail while saving it locally
		// leaves an unreachable device record on the server.
		return state.ErrAlreadyEnrolled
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
	behaviorEnabled := flags.Bool("behavior-enabled", true, "enable Linux behavior and network collection")
	sessionEgressEnabled := flags.Bool("session-egress", true, "collect bytes returned through inbound SSH/FTP/RDP/VNC sessions")
	rdpFileChannel := flags.Bool("rdp-file-channel", true, "collect confirmed file transfers from verified xrdp-chansrv sessions")
	sessionFocused := flags.Bool("session-focused", true, "prioritize interactive users and transfer tools over system daemon noise")
	corporateCIDRs := flags.String("corporate-cidrs", "172.16.50.0/24,172.16.10.0/24,192.168.9.0/24", "comma-separated corporate IPv4 CIDRs")
	vpnCIDRs := flags.String("vpn-cidrs", "10.1.1.0/24", "comma-separated VPN IPv4 CIDRs")
	corporateInterval := flags.Duration("corporate-interval", networkpolicy.DefaultCorporateInterval, "normal upload interval on the corporate network")
	corporateHighInterval := flags.Duration("corporate-high-interval", networkpolicy.DefaultCorporateHighInterval, "upload interval after high-priority events on the corporate network")
	vpnInterval := flags.Duration("vpn-interval", networkpolicy.DefaultVPNInterval, "normal upload interval through VPN")
	vpnHighInterval := flags.Duration("vpn-high-interval", networkpolicy.DefaultVPNHighInterval, "upload interval after high-priority events through VPN")
	externalInterval := flags.Duration("external-interval", networkpolicy.DefaultExternalInterval, "normal upload interval while external or unreachable")
	externalRetryMin := flags.Duration("external-retry-min", networkpolicy.DefaultExternalRetryMin, "initial retry delay while external")
	externalRetryMax := flags.Duration("external-retry-max", networkpolicy.DefaultExternalRetryMax, "maximum retry delay while external")
	contextRefresh := flags.Duration("context-refresh-interval", networkpolicy.DefaultContextRefreshInterval, "network context detection interval")
	proxyIP := flags.String("proxy-ip", "172.16.10.253", "AI proxy IP used to mark via_proxy connections")
	contentEnabled := flags.Bool("content-enabled", true, "enabled bounded plaintext DLP capture for supported tools")
	spoolMaxBytes := flags.Int64("spool-max-bytes", spool.DefaultMaxBytes, "encrypted local spool size limit")
	browserBridgeEnabled := flags.Bool("browser-bridge", true, "enable local browser native-messaging bridge")
	browserSocket := flags.String("browser-socket", browserbridge.DefaultSocketPath, "local Unix socket used by the browser native host")
	libsslPath := flags.String("libssl-path", "", "optional path to OpenSSL libssl used by the content sensor")
	fingerprintBundle := flags.String("fingerprint-bundle", "", "optional signed digest-only fingerprint bundle")
	fingerprintPublicKey := flags.String("fingerprint-public-key", "", "Ed25519 public key for the fingerprint bundle")
	fingerprintKeyFile := flags.String("fingerprint-key-file", "", "file containing the HMAC key for keyed fingerprints")
	releasePublicKeyFile := flags.String("release-public-key-file", "/etc/argus/release-signing-public.key", "Ed25519 public key for signed agent releases; absent file disables updates")
	releaseURL := flags.String("release-url", "https://sec.tri.local:8443", "signed agent release service URL")
	updateCheckInterval := flags.Duration("update-check-interval", updater.DefaultCheckInterval, "signed release check interval")
	updateActivationWindow := flags.Duration("update-activation-window", updater.DefaultActivationWindow, "time allowed for a new agent version to confirm activation")
	updateBinaryPath := flags.String("update-binary-path", "/usr/local/bin/argus-agent", "installed agent binary path")
	updateUnitPath := flags.String("update-unit-path", "/etc/systemd/system/argus-agent.service", "installed agent systemd unit path")
	updateCAPath := flags.String("update-ca-path", "/etc/pki/ca-trust/source/anchors/argus-tri-ca.crt", "installed internal CA path")
	allowSignedRollback := flags.Bool("allow-signed-rollback", false, "allow a signed release to roll back to the previous recorded version")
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
	if *updateCheckInterval < 10*time.Second {
		return errors.New("--update-check-interval must be at least 10s")
	}
	if *updateActivationWindow < 10*time.Second {
		return errors.New("--update-activation-window must be at least 10s")
	}
	if *spoolMaxBytes < 1024 {
		return errors.New("--spool-max-bytes must be at least 1024")
	}
	corporatePrefixes, err := networkpolicy.ParseCIDRs(*corporateCIDRs)
	if err != nil {
		return fmt.Errorf("--corporate-cidrs: %w", err)
	}
	vpnPrefixes, err := networkpolicy.ParseCIDRs(*vpnCIDRs)
	if err != nil {
		return fmt.Errorf("--vpn-cidrs: %w", err)
	}
	if *corporateInterval <= 0 || *corporateHighInterval <= 0 || *vpnInterval <= 0 ||
		*vpnHighInterval <= 0 || *externalInterval <= 0 ||
		*externalRetryMin <= 0 || *externalRetryMax < *externalRetryMin || *contextRefresh < time.Second {
		return errors.New("network intervals must be positive, external retry max must be >= min, and context refresh must be at least 1s")
	}
	policyDetector := networkpolicy.NewDetector(networkpolicy.Config{
		CorporateCIDRs: corporatePrefixes, VPNCIDRs: vpnPrefixes,
		CorporateInterval: *corporateInterval, CorporateHigh: *corporateHighInterval,
		VPNInterval: *vpnInterval, VPNHigh: *vpnHighInterval,
		ExternalInterval: *externalInterval,
		ExternalRetryMin: *externalRetryMin, ExternalRetryMax: *externalRetryMax,
		ConnectedRetryMin: networkpolicy.DefaultConnectedRetryMin,
		ConnectedRetryMax: networkpolicy.DefaultConnectedRetryMax,
		RefreshInterval:   *contextRefresh,
	})
	store := state.New(*stateDir)
	spoolStore, err := spool.Open(*stateDir, spool.Options{MaxBytes: *spoolMaxBytes})
	if err != nil {
		return fmt.Errorf("open encrypted spool: %w", err)
	}
	enrollment, err := store.LoadEnrollment()
	if err != nil {
		return err
	}
	if needsRenewal, _, renewalErr := certrenew.NeedsRenewal(enrollment.CertPEM, time.Now()); renewalErr != nil {
		log.Printf("argus-agent: certificate renewal check failed, continuing with current certificate: %v", renewalErr)
	} else if needsRenewal {
		oldClient, clientErr := agent.NewMTLSClient(enrollment, *serverCA, 20*time.Second)
		if clientErr != nil {
			log.Printf("argus-agent: certificate renewal skipped: %v", clientErr)
		} else {
			renewCtx, cancelRenew := context.WithTimeout(context.Background(), 25*time.Second)
			renewed, renewErr := certrenew.Renew(renewCtx, enrollment, store, oldClient, *serverURL, time.Now())
			cancelRenew()
			oldClient.CloseIdleConnections()
			if renewErr != nil {
				log.Printf("argus-agent: certificate renewal failed, continuing with current certificate: %v", renewErr)
			} else {
				enrollment = renewed
				log.Printf("argus-agent: device certificate renewed; new expiry %s", certificateExpiry(renewed.CertPEM))
			}
		}
	}
	certificateNotAfter := ""
	if expiry, parseErr := certrenew.CertificateNotAfter(enrollment.CertPEM, time.Now()); parseErr == nil {
		certificateNotAfter = expiry.UTC().Format(time.RFC3339)
	}
	httpClient, err := agent.NewMTLSClient(enrollment, *serverCA, 20*time.Second)
	if err != nil {
		return err
	}
	var agentUpdater *updater.Updater
	if !*once && strings.TrimSpace(*releasePublicKeyFile) != "" {
		rawKey, readErr := readSmallFile(*releasePublicKeyFile, 4096)
		if errors.Is(readErr, os.ErrNotExist) {
			log.Printf("argus-agent: signed updates disabled; release public key %s is absent", *releasePublicKeyFile)
		} else if readErr != nil {
			return fmt.Errorf("read release public key: %w", readErr)
		} else {
			publicKey, decodeErr := decodeEd25519PublicKey(rawKey)
			if decodeErr != nil {
				return fmt.Errorf("release public key: %w", decodeErr)
			}
			agentUpdater, err = updater.New(updater.Config{
				ServerURL: *releaseURL, StateDir: *stateDir,
				BinaryPath: *updateBinaryPath, UnitPath: *updateUnitPath, CAPath: *updateCAPath,
				CurrentVersion: Version, PublicKey: publicKey, AllowRollback: *allowSignedRollback,
				CheckInterval: *updateCheckInterval, ActivationWindow: *updateActivationWindow,
				Client: httpClient,
			})
			if err != nil {
				return fmt.Errorf("initialize signed updater: %w", err)
			}
			agentUpdater.SetErrorHandler(func(updateErr error) {
				log.Printf("argus-agent: signed update check failed: %v", updateErr)
			})
		}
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
	accounts := identity.NewResolver(identity.Options{})
	var behaviorCollector behavior.Collector
	var linuxBehavior *behavior.LinuxCollector
	if *behaviorEnabled {
		linuxBehavior = behavior.NewLinuxCollector(behavior.LinuxOptions{
			PollInterval:   *behaviorInterval,
			ProxyIP:        *proxyIP,
			LocalIP:        ip,
			EmitInitial:    *once,
			SessionFocused: *sessionFocused,
			SessionEgress:  *sessionEgressEnabled,
			Accounts:       accounts,
		})
		behaviorCollector = linuxBehavior
	}
	var contentCollector behavior.Collector
	var contentInstance *content.Collector
	var rdpCollector behavior.Collector
	if *sessionEgressEnabled && *rdpFileChannel {
		rdpCollector = rdpchannel.New(rdpchannel.Options{
			StatePath:  filepath.Join(*stateDir, "rdp-channel-state.json"),
			StartAtEnd: true,
			Accounts:   accounts,
		})
	}
	var refreshFingerprints func(context.Context) error
	if *contentEnabled {
		scanner, pubKey, hmacKey, err := buildContentScanner(*fingerprintBundle, *fingerprintPublicKey, *fingerprintKeyFile)
		if err != nil {
			return err
		}
		contentInstance = content.NewCollector(scanner, content.CollectorOptions{
			LibraryPath: *libsslPath,
			ProxyIP:     *proxyIP,
			Accounts:    accounts,
			FlowResolver: func(pid int) *v1.Flow {
				if linuxBehavior == nil {
					return nil
				}
				return linuxBehavior.CurrentFlow(pid)
			},
		})
		contentCollector = contentInstance
		if len(pubKey) == ed25519.PublicKeySize && len(hmacKey) >= 16 {
			lastBundleKey := ""
			refreshFingerprints = func(ctx context.Context) error {
				bundle, found, err := fetchCurrentFingerprintBundle(ctx, httpClient, *serverURL, pubKey)
				if err != nil || !found {
					return err
				}
				bundleKey := bundle.Version + "\x00" + bundle.KeyID + "\x00" + bundle.Algorithm
				if bundleKey == lastBundleKey {
					return nil
				}
				next, err := content.NewScanner(content.ScannerOptions{HMACKey: hmacKey, Fingerprints: bundle.Fingerprints()})
				if err != nil {
					return err
				}
				contentInstance.SetScanner(next)
				lastBundleKey = bundleKey
				return nil
			}
		}
	}
	runner := &agent.Runner{
		Store:               store,
		Spool:               spoolStore,
		Collector:           collector,
		Behavior:            behaviorCollector,
		RDP:                 rdpCollector,
		Content:             contentCollector,
		RefreshFingerprints: refreshFingerprints,
		Sender:              agent.Uploader{ServerURL: *serverURL, Client: httpClient},
		NetworkPolicy:       policyDetector,
		Options: agent.RunOptions{
			DeviceID:            enrollment.DeviceID,
			AgentVersion:        Version,
			CertificateNotAfter: certificateNotAfter,
			Interval:            *interval,
			Key:                 enrollment.PrivateKey,
			Now:                 time.Now,
		},
	}
	if agentUpdater != nil {
		runner.OnHeartbeatSent = func(version string) error {
			return agentUpdater.ConfirmHeartbeat(version)
		}
		runner.UpdateStatus = func() agent.UpdateStatus {
			state := agentUpdater.State()
			return agent.UpdateStatus{
				State: state.Status, PreviousVersion: state.PreviousVersion,
				TargetVersion: state.AttemptedVersion, RollbackCount: state.RollbackCount,
				Error: state.LastError,
			}
		}
	}
	if *once {
		_, err := runner.SendOnce(context.Background())
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var bridgeServer *browserbridge.Server
	if *browserBridgeEnabled {
		bridgeServer, err = browserbridge.Start(ctx, browserbridge.Options{
			SocketPath: *browserSocket,
			Spool:      spoolStore,
			DeviceID:   enrollment.DeviceID,
			Hostname:   hostname,
			IP:         ip,
			ClockTrust: v1.ClockTrustUnreliable,
			Wake:       policyDetector.Notify,
			Accounts:   accounts,
		})
		if err != nil {
			log.Printf("argus-agent: browser bridge unavailable, continuing without browser URL telemetry: %v", err)
		} else {
			defer bridgeServer.Close()
		}
	}
	go policyDetector.Run(ctx)
	go runRenewalLoop(ctx, stop, store, *serverCA, *serverURL)
	if agentUpdater != nil {
		go agentUpdater.Run(ctx)
	}
	return runner.Run(ctx)
}

func certificateExpiry(certPEM []byte) time.Time {
	expiry, _ := certrenew.CertificateNotAfter(certPEM, time.Now())
	return expiry.UTC()
}

func runRenewalLoop(ctx context.Context, cancel context.CancelFunc, store *state.Store, serverCA, serverURL string) {
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			current, err := store.LoadEnrollment()
			if err != nil {
				log.Printf("argus-agent: certificate renewal load failed: %v", err)
				continue
			}
			needsRenewal, _, err := certrenew.NeedsRenewal(current.CertPEM, time.Now())
			if err != nil {
				log.Printf("argus-agent: certificate renewal check failed: %v", err)
				continue
			}
			if !needsRenewal {
				continue
			}
			client, err := agent.NewMTLSClient(current, serverCA, 20*time.Second)
			if err != nil {
				log.Printf("argus-agent: certificate renewal client failed: %v", err)
				continue
			}
			renewCtx, renewCancel := context.WithTimeout(ctx, 25*time.Second)
			_, err = certrenew.Renew(renewCtx, current, store, client, serverURL, time.Now())
			renewCancel()
			client.CloseIdleConnections()
			if err != nil {
				log.Printf("argus-agent: certificate renewal failed: %v", err)
				continue
			}
			log.Printf("argus-agent: device certificate renewed; restarting agent to activate new identity")
			cancel()
			return
		}
	}
}

func readSmallFile(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return nil, errors.New("public key file must be a small regular file")
	}
	return os.ReadFile(path)
}

func buildContentScanner(bundlePath, publicKeyPath, keyPath string) (*content.Scanner, ed25519.PublicKey, []byte, error) {
	key := make([]byte, 32)
	var fingerprints []content.Fingerprint
	var publicKey ed25519.PublicKey
	var hmacKey []byte
	if publicKeyPath != "" {
		rawKey, err := os.ReadFile(publicKeyPath)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("read fingerprint public key: %w", err)
		}
		publicKey, err = decodeEd25519PublicKey(rawKey)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	if keyPath != "" {
		rawKey, err := readPrivateFile(keyPath, 4096)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("read fingerprint HMAC key: %w", err)
		}
		hmacKey, err = content.DecodeHMACKey(rawKey)
		if err != nil {
			return nil, nil, nil, err
		}
		key = append([]byte(nil), hmacKey...)
	}
	if bundlePath != "" {
		if len(publicKey) != ed25519.PublicKeySize || len(hmacKey) < 16 {
			return nil, nil, nil, errors.New("--fingerprint-bundle requires both --fingerprint-public-key and --fingerprint-key-file")
		}
		bundle, err := content.LoadSignedBundle(bundlePath, publicKey)
		if err != nil {
			return nil, nil, nil, err
		}
		fingerprints = bundle.Fingerprints()
	} else if _, err := rand.Read(key); err != nil {
		return nil, nil, nil, fmt.Errorf("generate content evidence key: %w", err)
	}
	scanner, err := content.NewScanner(content.ScannerOptions{HMACKey: key, Fingerprints: fingerprints})
	return scanner, publicKey, hmacKey, err
}

func readPrivateFile(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("file must be regular and have no group/other permissions")
	}
	if info.Size() <= 0 || info.Size() > max {
		return nil, errors.New("file size is outside allowed bounds")
	}
	return os.ReadFile(path)
}

func decodeEd25519PublicKey(raw []byte) (ed25519.PublicKey, error) {
	encoded := strings.TrimSpace(string(raw))
	if decoded, err := hex.DecodeString(encoded); err == nil && len(decoded) == ed25519.PublicKeySize {
		return ed25519.PublicKey(decoded), nil
	}
	for _, decoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if decoded, err := decoding.DecodeString(encoded); err == nil && len(decoded) == ed25519.PublicKeySize {
			return ed25519.PublicKey(decoded), nil
		}
	}
	return nil, errors.New("Ed25519 public key must encode exactly 32 bytes")
}

func fetchCurrentFingerprintBundle(ctx context.Context, client *http.Client, serverURL string, publicKey ed25519.PublicKey) (content.ImportedBundle, bool, error) {
	endpoint := strings.TrimRight(serverURL, "/") + "/agent/v1/fingerprints/current"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return content.ImportedBundle{}, false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return content.ImportedBundle{}, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return content.ImportedBundle{}, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return content.ImportedBundle{}, false, fmt.Errorf("fingerprint bundle endpoint returned HTTP %d", resp.StatusCode)
	}
	var wire struct {
		Version   string    `json:"version"`
		KeyID     string    `json:"key_id"`
		Algorithm string    `json:"algorithm"`
		IssuedAt  time.Time `json:"issued_at"`
		Digests   []string  `json:"digests"`
		Signature string    `json:"signature"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&wire); err != nil {
		return content.ImportedBundle{}, false, fmt.Errorf("decode current fingerprint bundle: %w", err)
	}
	raw, err := json.Marshal(content.Bundle{
		Version: wire.Version, KeyID: wire.KeyID, Algorithm: wire.Algorithm,
		IssuedAt: wire.IssuedAt, Digests: wire.Digests, Signature: wire.Signature,
	})
	if err != nil {
		return content.ImportedBundle{}, false, err
	}
	bundle, err := content.ParseSignedBundle(raw, publicKey)
	return bundle, err == nil, err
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
