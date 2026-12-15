package renew

import (
	"bytes"
	"context"
	"crypto/ecdsa"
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

	"github.com/gtese/argus/agent/internal/enroll"
	"github.com/gtese/argus/agent/internal/state"
)

const (
	RenewBefore        = 30 * 24 * time.Hour
	MinimumRenewedLife = 60 * 24 * time.Hour
	MaximumRenewedLife = 366 * 24 * time.Hour
	maxRenewalResponse = 1 << 20
)

type Response struct {
	DeviceID         string `json:"device_id"`
	CertificatePEM   string `json:"certificate_pem"`
	CACertificatePEM string `json:"ca_certificate_pem"`
}

func CertificateNotAfter(certPEM []byte, now time.Time) (time.Time, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return time.Time{}, errors.New("device certificate is not valid PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse device certificate: %w", err)
	}
	if now.After(cert.NotAfter) {
		return cert.NotAfter, errors.New("device certificate is expired")
	}
	return cert.NotAfter, nil
}

func NeedsRenewal(certPEM []byte, now time.Time) (bool, time.Time, error) {
	expires, err := CertificateNotAfter(certPEM, now)
	if err != nil {
		return false, time.Time{}, err
	}
	return expires.Sub(now) <= RenewBefore, expires, nil
}

// Renew generates a new key locally, authenticates with the current valid
// device certificate, validates the returned certificate, and only then
// atomically replaces local enrollment state.
func Renew(ctx context.Context, current state.Enrollment, store *state.Store, client *http.Client, serverURL string, now time.Time) (state.Enrollment, error) {
	base, err := url.Parse(serverURL)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return state.Enrollment{}, errors.New("renewal server URL must be an absolute https URL")
	}
	if client == nil {
		return state.Enrollment{}, errors.New("renewal HTTP client is required")
	}
	key, err := enroll.GenerateKey()
	if err != nil {
		return state.Enrollment{}, err
	}
	csrPEM, err := enroll.CreateCSR(key, current.DeviceID)
	if err != nil {
		return state.Enrollment{}, err
	}
	payload, err := json.Marshal(struct {
		CSRPEM string `json:"csr_pem"`
	}{CSRPEM: string(csrPEM)})
	if err != nil {
		return state.Enrollment{}, fmt.Errorf("encode renewal request: %w", err)
	}
	endpoint := strings.TrimRight(serverURL, "/") + "/agent/v1/renew"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return state.Enrollment{}, fmt.Errorf("create renewal request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return state.Enrollment{}, fmt.Errorf("certificate renewal request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRenewalResponse+1))
	if err != nil {
		return state.Enrollment{}, fmt.Errorf("read renewal response: %w", err)
	}
	if len(body) > maxRenewalResponse {
		return state.Enrollment{}, errors.New("renewal response is too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return state.Enrollment{}, fmt.Errorf("certificate renewal rejected with HTTP %d", resp.StatusCode)
	}
	var output Response
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&output); err != nil {
		return state.Enrollment{}, fmt.Errorf("decode renewal response: %w", err)
	}
	if output.DeviceID != current.DeviceID {
		return state.Enrollment{}, errors.New("renewed certificate response belongs to another device")
	}
	certPEM := []byte(output.CertificatePEM)
	caPEM := []byte(output.CACertificatePEM)
	leaf, err := parseFirstCertificate(certPEM)
	if err != nil {
		return state.Enrollment{}, fmt.Errorf("invalid renewed certificate: %w", err)
	}
	issuer, err := parseFirstCertificate(caPEM)
	if err != nil {
		return state.Enrollment{}, fmt.Errorf("invalid renewed CA chain: %w", err)
	}
	if leaf.Subject.CommonName != current.DeviceID {
		return state.Enrollment{}, errors.New("renewed certificate identity does not match this device")
	}
	if err := leaf.CheckSignatureFrom(issuer); err != nil {
		return state.Enrollment{}, fmt.Errorf("renewed certificate is not signed by returned CA: %w", err)
	}
	publicKey, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !publicKey.Equal(&key.PublicKey) {
		return state.Enrollment{}, errors.New("renewed certificate public key does not match locally generated key")
	}
	clientAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			clientAuth = true
			break
		}
	}
	if !clientAuth {
		return state.Enrollment{}, errors.New("renewed certificate is not valid for client authentication")
	}
	lifetime := leaf.NotAfter.Sub(now)
	if now.Before(leaf.NotBefore) || lifetime < MinimumRenewedLife || lifetime > MaximumRenewedLife {
		return state.Enrollment{}, errors.New("renewed certificate validity window is invalid")
	}
	if err := store.ReplaceEnrollment(current.DeviceID, key, certPEM, caPEM); err != nil {
		return state.Enrollment{}, fmt.Errorf("persist renewed enrollment: %w", err)
	}
	return state.Enrollment{
		DeviceID: current.DeviceID, PrivateKey: key, CertPEM: certPEM, CAPEM: caPEM,
	}, nil
}

func parseFirstCertificate(raw []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("input is not a PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}
