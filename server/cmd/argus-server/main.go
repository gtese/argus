package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gtese/argus/server/internal/archive"
	"github.com/gtese/argus/server/internal/auth"
	"github.com/gtese/argus/server/internal/config"
	"github.com/gtese/argus/server/internal/fingerprint"
	"github.com/gtese/argus/server/internal/httpapi"
	argusoidc "github.com/gtese/argus/server/internal/oidc"
	"github.com/gtese/argus/server/internal/pki"
	"github.com/gtese/argus/server/internal/store"
)

func main() {
	var err error
	switch firstArg(os.Args[1:]) {
	case "hash-password":
		err = runHashPassword(os.Stdin, os.Stdout)
	case "init-ca":
		err = runInitCA(os.Args[2:], os.Stdout)
	default:
		err = runServer()
	}
	if err != nil {
		log.Fatal(err)
	}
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
