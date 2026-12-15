package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gtese/argus/agent/internal/agent"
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
	stateDir := flags.String("state-dir", "/var/lib/argus-agent", "local state directory")
	hostnameOverride := flags.String("hostname", "", "override hostname")
	ipOverride := flags.String("ip", "", "override primary IP")
	caFile := flags.String("ca-file", "", "optional enrollment server CA certificate")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *token == "" {
		return errors.New("--token is required")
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
	}).Enroll(context.Background(), *token, hostname, ip)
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
	stateDir := flags.String("state-dir", "/var/lib/argus-agent", "local state directory")
	interval := flags.Duration("interval", time.Minute, "inventory interval")
	hostnameOverride := flags.String("hostname", "", "override hostname")
	ipOverride := flags.String("ip", "", "override primary IP")
	once := flags.Bool("once", false, "send one batch and exit")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *interval < time.Second {
		return errors.New("--interval must be at least 1s")
	}
	store := state.New(*stateDir)
	enrollment, err := store.LoadEnrollment()
	if err != nil {
		return err
	}
	httpClient, err := agent.NewMTLSClient(enrollment, 20*time.Second)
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
	runner := &agent.Runner{
		Store:     store,
		Collector: collector,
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
