package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gtese/argus/agent/internal/state"
	v1 "github.com/gtese/argus/contracts/v1"
)

const maxUploadResponse = 64 * 1024

type Uploader struct {
	ServerURL string
	Client    *http.Client
}

func NewMTLSClient(enrollment state.Enrollment, timeout time.Duration) (*http.Client, error) {
	keyDER, err := x509.MarshalPKCS8PrivateKey(enrollment.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("marshal client private key: %w", err)
	}
	cert, err := tls.X509KeyPair(enrollment.CertPEM, pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: keyDER,
	}))
	if err != nil {
		return nil, fmt.Errorf("load client certificate: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(enrollment.CAPEM) {
		return nil, errors.New("load CA certificate")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			RootCAs:      roots,
			Certificates: []tls.Certificate{cert},
			ServerName:   "",
		},
		ForceAttemptHTTP2: true,
	}
	return &http.Client{Transport: transport, Timeout: timeout}, nil
}

func (u Uploader) Send(ctx context.Context, batch v1.Batch) error {
	if u.Client == nil {
		return errors.New("uploader HTTP client is required")
	}
	parsed, err := url.Parse(u.ServerURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return errors.New("uploader server URL must be an absolute https URL")
	}
	if err := batch.Validate(); err != nil {
		return fmt.Errorf("invalid batch: %w", err)
	}
	body, err := json.Marshal(batch)
	if err != nil {
		return fmt.Errorf("encode batch: %w", err)
	}
	endpoint := strings.TrimRight(u.ServerURL, "/") + "/agent/v1/events"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create upload request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := u.Client.Do(req)
	if err != nil {
		return fmt.Errorf("upload batch: %w", err)
	}
	defer resp.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(resp.Body, maxUploadResponse+1))
	if err != nil {
		return fmt.Errorf("read upload response: %w", err)
	}
	if len(responseBody) > maxUploadResponse {
		return errors.New("upload response is too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("upload rejected with HTTP %d", resp.StatusCode)
	}
	return nil
}
