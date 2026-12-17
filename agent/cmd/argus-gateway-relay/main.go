package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"strings"
	"syscall"
	"time"

	agentpkg "github.com/gtese/argus/agent/internal/agent"
	"github.com/gtese/argus/agent/internal/enroll"
	"github.com/gtese/argus/agent/internal/gatewayrelay"
	"github.com/gtese/argus/agent/internal/inventory"
	certrenew "github.com/gtese/argus/agent/internal/renew"
	"github.com/gtese/argus/agent/internal/state"
)

var Version = "0.5.0"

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
		err = runRelay(os.Args[2:])
	case "version":
		fmt.Println(Version)
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "argus-gateway-relay:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: argus-gateway-relay <enroll|run|version> [flags]")
}

func runEnroll(args []string) error {
	flags := flag.NewFlagSet("enroll", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	serverURL := flags.String("server", "https://sec.tri.local", "Argus enrollment server URL")
	token := flags.String("token", "", "one-time gateway enrollment token")
	tokenFile := flags.String("token-file", "", "file containing the one-time gateway enrollment token")
	stateDir := flags.String("state-dir", "/var/lib/argus-gateway-relay", "local state directory")
	hostnameOverride := flags.String("hostname", "", "override hostname")
	ipOverride := flags.String("ip", "", "override primary IP")
	caFile := flags.String("ca-file", "", "optional enrollment server CA certificate")
	if err := flags.Parse(args); err != nil {
		return err
	}
	deviceStore := state.New(*stateDir)
	if deviceStore.IsEnrolled() {
		return state.ErrAlreadyEnrolled
	}
	enrollmentToken, err := readEnrollmentToken(*token, *tokenFile)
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
		target, targetErr := serverTarget(*serverURL)
		if targetErr != nil {
			return targetErr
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
		ServerURL: *serverURL, Version: "gateway-relay/" + Version, Client: client,
	}).Enroll(context.Background(), enrollmentToken, hostname, ip)
	if err != nil {
		return err
	}
	if result.Role != "gateway" {
		return fmt.Errorf("enrollment token assigned role %q; a gateway enrollment token is required", result.Role)
	}
	relayStore := gatewayrelay.NewStore(*stateDir)
	if err := relayStore.Save(gatewayrelay.State{Version: 1, Role: "gateway", Files: map[string]gatewayrelay.FileCursor{}}); err != nil {
		return err
	}
	if err := deviceStore.SaveEnrollment(result.DeviceID, result.PrivateKey, result.CertPEM, result.CAPEM); err != nil {
		return err
	}
	fmt.Printf("enrolled gateway %s in %s\n", result.DeviceID, *stateDir)
	return nil
}

func runRelay(args []string) error {
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	serverURL := flags.String("server", "https://sec.tri.local:8443", "Argus mTLS gateway-summary server URL")
	serverCA := flags.String("server-ca", "", "optional CA certificate used to verify the Argus server certificate")
	stateDir := flags.String("state-dir", "/var/lib/argus-gateway-relay", "local state directory")
	strictLog := flags.String("strict-log", "/var/log/squid/strict-access.log", "Squid strict access log")
	aiLog := flags.String("ai-log", "/var/log/squid/ai-proxy-access.log", "Squid AI proxy access log")
	pollInterval := flags.Duration("poll-interval", 2*time.Second, "log polling interval")
	heartbeatInterval := flags.Duration("heartbeat-interval", 30*time.Second, "gateway liveness heartbeat interval")
	maxBackoff := flags.Duration("max-backoff", time.Minute, "maximum retry delay after an upload failure")
	startAtBeginning := flags.Bool("start-at-beginning", false, "read existing log contents on first start")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *pollInterval < 250*time.Millisecond || *maxBackoff < *pollInterval || *maxBackoff > 10*time.Minute {
		return errors.New("poll interval must be at least 250ms and max backoff must be between poll interval and 10m")
	}
	if *heartbeatInterval < 5*time.Second || *heartbeatInterval > 5*time.Minute {
		return errors.New("heartbeat interval must be between 5s and 5m")
	}
	relayStore := gatewayrelay.NewStore(*stateDir)
	relayState, err := relayStore.Load()
	if err != nil {
		return err
	}
	if relayState.Role != "gateway" {
		return errors.New("state is not enrolled for the gateway role")
	}
	deviceStore := state.New(*stateDir)
	enrollment, err := deviceStore.LoadEnrollment()
	if err != nil {
		return fmt.Errorf("load gateway enrollment: %w", err)
	}
	client, err := agentpkg.NewMTLSClient(enrollment, *serverCA, 30*time.Second)
	if err != nil {
		return err
	}
	runner := &gatewayrelay.Runner{
		GatewayID: enrollment.DeviceID, PrivateKey: enrollment.PrivateKey,
		Sources: []gatewayrelay.Source{
			{Name: "squid-strict", Path: *strictLog, Policy: "squid-strict"},
			{Name: "squid-ai", Path: *aiLog, Policy: "squid-ai"},
		},
		State: relayStore, Sender: gatewayrelay.Uploader{ServerURL: *serverURL, Client: client},
		StartAtBeginning: *startAtBeginning,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := log.New(os.Stderr, "argus-gateway-relay: ", log.LstdFlags)
	delay := *pollInterval
	lastHeartbeat := time.Time{}
	for {
		sent, runErr := runner.RunOnce(ctx)
		now := time.Now()
		if runErr == nil && sent > 0 {
			lastHeartbeat = now
		}
		if runErr == nil && now.Sub(lastHeartbeat) >= *heartbeatInterval {
			if sender, ok := runner.Sender.(interface {
				Heartbeat(context.Context) error
			}); ok {
				if err := sender.Heartbeat(ctx); err != nil {
					runErr = err
				} else {
					lastHeartbeat = now
				}
			}
		}
		if runErr != nil {
			if ctx.Err() != nil {
				return nil
			}
			logger.Printf("delivery failed; retrying in %s: %v", delay, runErr)
			delay = retryDelay(delay, *maxBackoff)
		} else {
			if sent > 0 {
				logger.Printf("delivered %d gateway summaries", sent)
			}
			delay = *pollInterval
			nextEnrollment, renewed, renewErr := renewIfDue(ctx, *serverURL, deviceStore, client)
			if renewErr != nil {
				logger.Printf("certificate renewal deferred: %v", renewErr)
			} else if renewed {
				enrollment = nextEnrollment
				client, err = agentpkg.NewMTLSClient(enrollment, *serverCA, 30*time.Second)
				if err != nil {
					return fmt.Errorf("load renewed gateway certificate: %w", err)
				}
				runner.PrivateKey = enrollment.PrivateKey
				runner.Sender = gatewayrelay.Uploader{ServerURL: *serverURL, Client: client}
				logger.Print("gateway certificate renewed")
			}
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

func renewIfDue(ctx context.Context, serverURL string, deviceStore *state.Store, client *http.Client) (state.Enrollment, bool, error) {
	current, err := deviceStore.LoadEnrollment()
	if err != nil {
		return state.Enrollment{}, false, err
	}
	needsRenewal, _, err := certrenew.NeedsRenewal(current.CertPEM, time.Now())
	if err != nil || !needsRenewal {
		return current, false, err
	}
	renewed, err := certrenew.Renew(ctx, current, deviceStore, client, serverURL, time.Now())
	if err != nil {
		return current, false, err
	}
	return renewed, true, nil
}

func retryDelay(current, maximum time.Duration) time.Duration {
	next := current * 2
	if next > maximum {
		return maximum
	}
	return next
}

func readEnrollmentToken(token, tokenFile string) (string, error) {
	if tokenFile != "" {
		info, err := os.Stat(tokenFile)
		if err != nil {
			return "", fmt.Errorf("stat token file: %w", err)
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			return "", errors.New("token file must be regular with no group or other permissions")
		}
		raw, err := os.ReadFile(tokenFile)
		if err != nil {
			return "", fmt.Errorf("read token file: %w", err)
		}
		if len(raw) > 4096 {
			return "", errors.New("token file is too large")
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
		return "", errors.New("gateway enrollment token is required via --token, --token-file, or stdin")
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

func serverTarget(rawURL string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Hostname() == "" {
		return "", errors.New("invalid server URL")
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(parsed.Hostname(), port), nil
}
