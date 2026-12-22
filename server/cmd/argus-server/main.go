package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gtese/argus/server/internal/archive"
	"github.com/gtese/argus/server/internal/auth"
	"github.com/gtese/argus/server/internal/config"
	"github.com/gtese/argus/server/internal/delivery"
	"github.com/gtese/argus/server/internal/discovery"
	"github.com/gtese/argus/server/internal/fingerprint"
	"github.com/gtese/argus/server/internal/httpapi"
	"github.com/gtese/argus/server/internal/ipintel"
	argusoidc "github.com/gtese/argus/server/internal/oidc"
	"github.com/gtese/argus/server/internal/pki"
	"github.com/gtese/argus/server/internal/rules"
	"github.com/gtese/argus/server/internal/store"
	"github.com/gtese/argus/server/internal/vault"
)

func main() {
	var err error
	switch firstArg(os.Args[1:]) {
	case "hash-password":
		err = runHashPassword(os.Stdin, os.Stdout)
	case "init-ca":
		err = runInitCA(os.Args[2:], os.Stdout)
	case "sign-release":
		err = runSignRelease(os.Args[2:], os.Stdout)
	default:
		err = runServer()
	}
	if err != nil {
		log.Fatal(err)
	}
}

func runSignRelease(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("sign-release", flag.ContinueOnError)
	directory := fs.String("dir", "", "release artifact directory")
	version := fs.String("version", "", "agent release version")
	privateKeyFile := fs.String("private-key-file", "", "file containing Ed25519 seed/private key as hex or base64")
	sequence := fs.Uint64("sequence", 0, "monotonic release sequence")
	rollbackFrom := fs.String("rollback-from", "", "signed rollback source version")
	rollbackTo := fs.String("rollback-to", "", "signed rollback target version")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*directory) == "" || strings.TrimSpace(*version) == "" || strings.TrimSpace(*privateKeyFile) == "" {
		return fmt.Errorf("--dir, --version, and --private-key-file are required")
	}
	keyBytes, err := os.ReadFile(*privateKeyFile)
	if err != nil {
		return fmt.Errorf("read release private key: %w", err)
	}
	var rollback *delivery.RollbackIntent
	if *rollbackFrom != "" || *rollbackTo != "" {
		if *rollbackFrom == "" || *rollbackTo == "" || *sequence == 0 {
			return fmt.Errorf("--rollback-from and --rollback-to require each other and --sequence")
		}
		rollback = &delivery.RollbackIntent{FromVersion: *rollbackFrom, ToVersion: *rollbackTo}
	}
	if err := delivery.SignReleaseWithOptions(*directory, *version, string(keyBytes), *sequence, rollback); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "Argus signed release manifest")
	return err
}

func firstArg(args []string) string {
	if len(args) > 0 {
		return args[0]
	}
	return ""
}

func runHashPassword(in io.Reader, out io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(in, 4097))
	if err != nil {
		return err
	}
	if len(raw) > 4096 {
		return fmt.Errorf("password input is too long")
	}
	password := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, hash)
	return err
}

func runInitCA(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("init-ca", flag.ContinueOnError)
	rootCert := fs.String("root-cert", "/etc/argus/pki/root-ca.crt", "root CA certificate output")
	rootKey := fs.String("root-key", "", "required offline path for the root CA private key (must be outside /etc/argus)")
	issuingCert := fs.String("issuing-cert", "/etc/argus/pki/issuing-ca.crt", "issuing CA certificate output")
	issuingKey := fs.String("issuing-key", "/etc/argus/pki/issuing-ca.key", "issuing CA private key output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*rootKey) == "" {
		return fmt.Errorf("--root-key must name an offline backup path; the root CA key is never kept under /etc/argus")
	}
	cleanRootKey := filepath.Clean(*rootKey)
	if cleanRootKey == "/etc/argus" || strings.HasPrefix(cleanRootKey, "/etc/argus/") {
		return fmt.Errorf("--root-key must be outside /etc/argus")
	}
	if err := pki.InitCA(*rootCert, *rootKey, *issuingCert, *issuingKey, time.Now()); err != nil {
		return err
	}
	fmt.Fprintln(out, "Argus device CA initialized")
	return nil
}

func runServer() error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	if err := cfg.ValidateServer(); err != nil {
		return err
	}
	ctx := context.Background()
	repository, err := store.OpenPostgres(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer repository.Close()
	if err := repository.EnsureLocalAdmin(ctx, store.LocalAdmin{
		Username: cfg.AdminUsername, PasswordHash: cfg.AdminPasswordHash,
	}); err != nil {
		return fmt.Errorf("bootstrap local admin: %w", err)
	}
	if err := repository.BackfillEventPolicy(ctx); err != nil {
		return fmt.Errorf("classify retained events: %w", err)
	}
	issuer, err := pki.LoadIssuer(cfg.CACert, cfg.CAKey, cfg.CARootCert)
	if err != nil {
		return fmt.Errorf("load device CA: %w", err)
	}
	codec, err := auth.NewSessionCodec([]byte(cfg.SessionSecret), cfg.SessionTTL)
	if err != nil {
		return err
	}
	service := httpapi.Service{
		Store: repository, Sessions: codec, Issuer: issuer, AllowedOrigin: cfg.AllowedOrigin,
		FingerprintKeyIDs: cfg.FingerprintKeyIDs,
		Ops:               repository,
	}
	intelligence, err := ipintel.New(repository, ipintel.Options{Endpoint: cfg.IPIntelligenceURL})
	if err != nil {
		return fmt.Errorf("configure IP intelligence: %w", err)
	}
	service.IPIntel = intelligence
	if err := repository.FailInterruptedOps(ctx, time.Now().UTC()); err != nil {
		return fmt.Errorf("recover interrupted scan/deployment jobs: %w", err)
	}
	var allowedCIDRs []netip.Prefix
	for _, raw := range cfg.ScanAllowedCIDRs {
		prefix, parseErr := netip.ParsePrefix(raw)
		if parseErr != nil || !prefix.Addr().Is4() {
			return fmt.Errorf("invalid ARGUS_SCAN_ALLOWED_CIDRS entry %q", raw)
		}
		allowedCIDRs = append(allowedCIDRs, prefix.Masked())
	}
	excluded := make(map[netip.Addr]struct{})
	for _, raw := range cfg.ScanExcludedIPs {
		addr, parseErr := netip.ParseAddr(raw)
		if parseErr != nil || !addr.Is4() {
			return fmt.Errorf("invalid ARGUS_SCAN_EXCLUDED_IPS entry %q", raw)
		}
		excluded[addr] = struct{}{}
	}
	platformIP, err := netip.ParseAddr(cfg.PlatformIP)
	if err != nil || !platformIP.Is4() {
		return fmt.Errorf("invalid ARGUS_PLATFORM_IP")
	}
	excluded[platformIP] = struct{}{}
	service.Scanner, err = discovery.New(discovery.Config{
		AllowedCIDRs: allowedCIDRs, Excluded: excluded, PlatformIP: platformIP,
		Ports: []int{22, 443, 8443}, Concurrency: 16, RatePerSec: 20,
		Timeout: 500 * time.Millisecond, MaxHosts: 1024,
	})
	if err != nil {
		return fmt.Errorf("configure scanner: %w", err)
	}
	if cfg.CredentialMasterKey != "" {
		service.Vault, err = vault.New(cfg.CredentialMasterKey)
		if err != nil {
			return fmt.Errorf("configure credential vault: %w", err)
		}
	}
	if (cfg.ReleaseDirectory == "") != (cfg.ReleasePublicKey == "") {
		return fmt.Errorf("ARGUS_RELEASE_DIR and ARGUS_RELEASE_PUBLIC_KEY must be configured together")
	}
	if cfg.ReleaseDirectory != "" {
		service.Release, err = delivery.LoadRelease(cfg.ReleaseDirectory, cfg.ReleasePublicKey)
		if err != nil {
			return fmt.Errorf("load signed agent release: %w", err)
		}
		if err := repository.WriteAudit(ctx, store.AuditRecord{
			Actor: "system", Action: "release.publish", Target: service.Release.Release.Version,
			Result: "allowed", OccurredAt: time.Now().UTC(),
			Details: map[string]any{
				"os": service.Release.Release.OS, "arch": service.Release.Release.Arch,
				"published_at":   service.Release.Release.PublishedAt,
				"agent_sha256":   service.Release.Release.AgentSHA256,
				"service_sha256": service.Release.Release.ServiceSHA256,
				"ca_sha256":      service.Release.Release.CASHA256,
			},
		}); err != nil {
			return fmt.Errorf("audit signed agent release load: %w", err)
		}
		service.Deployer = &delivery.SSHDeployer{Package: service.Release, Store: repository, EnrollmentURL: "https://sec.tri.local"}
	}
	if cfg.FingerprintPublicKey != "" {
		service.Fingerprints, err = fingerprint.NewVerifier(cfg.FingerprintPublicKey)
		if err != nil {
			return fmt.Errorf("load fingerprint verifier: %w", err)
		}
	}
	var archiveManager *archive.Manager
	if cfg.ArchiveConfigured() {
		archiveManager, err = archive.NewManager(repository, archive.Config{
			Directory:        cfg.ArchiveDirectory,
			EncryptionKey:    cfg.ArchiveEncryptionKey,
			SigningKey:       cfg.ArchiveSigningKey,
			OnlineRetention:  time.Duration(cfg.ArchiveOnlineDays) * 24 * time.Hour,
			ArchiveRetention: time.Duration(cfg.ArchiveRetentionDays) * 24 * time.Hour,
			BatchSize:        cfg.ArchiveBatchSize, DryRun: cfg.ArchiveDryRun,
		})
		if err != nil {
			return fmt.Errorf("initialize archive worker: %w", err)
		}
		service.Archive = archiveManager
	}
	if cfg.OIDCEnabled {
		service.OIDC = argusoidc.NewManager(argusoidc.Config{
			Issuer: cfg.OIDCIssuer, ClientID: cfg.OIDCClientID,
			ClientSecret: cfg.OIDCClientSecret, RedirectURL: cfg.OIDCRedirectURL,
			AdminUsers: cfg.OIDCAdminUsers,
		})
	}
	admin := &http.Server{
		Addr: cfg.AdminAddr, Handler: httpapi.NewAdminHandler(service),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second,
	}
	agent := &http.Server{
		Addr: cfg.AgentAddr, Handler: httpapi.NewAgentHandler(service),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second,
	}
	errs := make(chan error, 2)
	go func() {
		log.Printf("argus admin API listening on %s", cfg.AdminAddr)
		errs <- admin.ListenAndServe()
	}()
	go func() {
		log.Printf("argus agent API listening on %s", cfg.AgentAddr)
		errs <- agent.ListenAndServe()
	}()
	done := make(chan os.Signal, 1)
	signal.Notify(done, syscall.SIGINT, syscall.SIGTERM)
	workerCtx, stopWorkers := context.WithCancel(context.Background())
	defer stopWorkers()
	alertEngine := rules.New(repository, repository, rules.Config{
		Interval: cfg.AlertInterval, OfflineAfter: cfg.ClientOfflineAfter,
		CertificateWindow: cfg.CertificateWarning, QueueWarning: cfg.QueueWarningPercent,
		SystemChangeAlerts: cfg.SystemChangeAlerts, RemoteSessionBytes: cfg.RemoteSessionBytes,
	})
	go alertEngine.Run(workerCtx, func(runErr error) {
		log.Printf("argus alert rules failed: %v", runErr)
	})
	if archiveManager != nil {
		go func() {
			ticker := time.NewTicker(cfg.ArchiveInterval)
			defer ticker.Stop()
			for {
				select {
				case <-workerCtx.Done():
					return
				case <-ticker.C:
					run, runErr := archiveManager.Run(workerCtx, nil)
					if runErr != nil {
						log.Printf("argus archive run failed: %v", runErr)
					} else {
						log.Printf("argus archive run %s: segments=%d events=%d purged=%d dry_run=%t",
							run.Status, run.Segments, run.EventsArchived, run.SegmentsPurged, run.DryRun)
					}
				}
			}
		}()
	}
	select {
	case err := <-errs:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-done:
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = admin.Shutdown(shutdownCtx)
	_ = agent.Shutdown(shutdownCtx)
	return nil
}
