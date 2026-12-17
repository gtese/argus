package enroll

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxResponseBytes = 1 << 20

type Request struct {
	Token        string `json:"token"`
	CSRPEM       string `json:"csr_pem"`
	Hostname     string `json:"hostname"`
	IP           string `json:"ip"`
	AgentVersion string `json:"agent_version"`
}

type Response struct {
	DeviceID         string `json:"device_id"`
	Role             string `json:"role,omitempty"`
	CertificatePEM   string `json:"certificate_pem"`
	CACertificatePEM string `json:"ca_certificate_pem"`
}

type Result struct {
	DeviceID   string
	Role       string
	PrivateKey *ecdsa.PrivateKey
	CertPEM    []byte
	CAPEM      []byte
}

type Enroller struct {
	ServerURL string
	Version   string
	Client    *http.Client
}

func GenerateKey() (*ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ECDSA key: %w", err)
	}
	return key, nil
}

func CreateCSR(key *ecdsa.PrivateKey, hostname string) ([]byte, error) {
	if strings.TrimSpace(hostname) == "" {
		return nil, errors.New("hostname is required")
	}
	template := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: hostname},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		return nil, fmt.Errorf("create certificate request: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

func (e Enroller) Enroll(ctx context.Context, token, hostname, ip string) (Result, error) {
	if strings.TrimSpace(token) == "" {
		return Result{}, errors.New("enrollment token is required")
	}
	base, err := url.Parse(e.ServerURL)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return Result{}, errors.New("server URL must be an absolute https URL")
	}
	key, err := GenerateKey()
	if err != nil {
		return Result{}, err
	}
	csrPEM, err := CreateCSR(key, hostname)
	if err != nil {
		return Result{}, err
	}
	payload, err := json.Marshal(Request{
		Token:        token,
		CSRPEM:       string(csrPEM),
		Hostname:     hostname,
		IP:           ip,
		AgentVersion: e.Version,
	})
	if err != nil {
		return Result{}, fmt.Errorf("encode enrollment request: %w", err)
	}
	endpoint := strings.TrimRight(e.ServerURL, "/") + "/agent/v1/enroll"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return Result{}, fmt.Errorf("create enrollment request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	client := e.Client
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return Result{}, fmt.Errorf("enrollment request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return Result{}, fmt.Errorf("read enrollment response: %w", err)
	}
	if len(body) > maxResponseBytes {
		return Result{}, errors.New("enrollment response is too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return Result{}, fmt.Errorf("enrollment rejected with HTTP %d", resp.StatusCode)
	}
	var out Response
	if err := json.Unmarshal(body, &out); err != nil {
		return Result{}, fmt.Errorf("decode enrollment response: %w", err)
	}
	if strings.TrimSpace(out.DeviceID) == "" {
		return Result{}, errors.New("enrollment response has no device_id")
	}
	certPEM := []byte(out.CertificatePEM)
	caPEM := []byte(out.CACertificatePEM)
	leaf, err := parseFirstCertificate(certPEM)
	if err != nil {
		return Result{}, fmt.Errorf("invalid issued certificate: %w", err)
	}
	ca, err := parseFirstCertificate(caPEM)
	if err != nil {
		return Result{}, fmt.Errorf("invalid CA certificate: %w", err)
	}
	now := time.Now()
	if leaf.Subject.CommonName != out.DeviceID {
		return Result{}, errors.New("issued certificate identity does not match device_id")
	}
	if err := leaf.CheckSignatureFrom(ca); err != nil {
		return Result{}, fmt.Errorf("issued certificate is not signed by returned CA: %w", err)
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return Result{}, errors.New("issued certificate is not currently valid")
	}
	clientAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			clientAuth = true
			break
		}
	}
	if !clientAuth {
		return Result{}, errors.New("issued certificate is not valid for client authentication")
	}
	return Result{DeviceID: out.DeviceID, Role: out.Role, PrivateKey: key, CertPEM: certPEM, CAPEM: caPEM}, nil
}

func parseFirstCertificate(raw []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("decoded output is not a PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}
