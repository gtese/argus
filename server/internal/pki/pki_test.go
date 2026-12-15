package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInitCAAndSignDeviceCSR(t *testing.T) {
	dir := t.TempDir()
	rootCert := filepath.Join(dir, "root.crt")
	rootKey := filepath.Join(dir, "root.key")
	issuingCert := filepath.Join(dir, "issuing.crt")
	issuingKey := filepath.Join(dir, "issuing.key")
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	if err := InitCA(rootCert, rootKey, issuingCert, issuingKey, now); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(rootKey); err != nil {
		t.Fatalf("remove offline root key: %v", err)
	}
	issuer, err := LoadIssuer(issuingCert, issuingKey, rootCert)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "ignored-client-name"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	deviceID := "0190f5be-6c00-7000-8000-000000000010"
	certPEM, fingerprint, err := issuer.SignDeviceCSR(csrPEM, deviceID, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(fingerprint) != 64 {
		t.Fatalf("fingerprint length = %d", len(fingerprint))
	}
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != deviceID {
		t.Fatalf("CN = %q", cert.Subject.CommonName)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("unexpected extended key usage: %#v", cert.ExtKeyUsage)
	}
	if got, want := cert.NotAfter, now.AddDate(0, 0, 90); !got.Equal(want) {
		t.Fatalf("NotAfter = %s, want %s", got, want)
	}
	chain := certificatesFromPEM(t, issuer.CAPEM())
	if len(chain) != 2 {
		t.Fatalf("CA chain has %d certificates, want 2", len(chain))
	}
	if err := cert.CheckSignatureFrom(chain[0]); err != nil {
		t.Fatalf("first returned CA certificate does not directly sign the device certificate: %v", err)
	}
	if err := chain[0].CheckSignatureFrom(chain[1]); err != nil {
		t.Fatalf("second returned CA certificate does not sign the issuing CA: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(issuer.CAPEM()) {
		t.Fatal("failed to load CA chain")
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		CurrentTime: now,
	}); err != nil {
		t.Fatalf("certificate verification failed: %v", err)
	}
}

func certificatesFromPEM(t *testing.T, raw []byte) []*x509.Certificate {
	t.Helper()
	var certs []*x509.Certificate
	for len(raw) > 0 {
		block, rest := pem.Decode(raw)
		if block == nil {
			break
		}
		raw = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatalf("parse CA certificate: %v", err)
		}
		certs = append(certs, cert)
	}
	return certs
}

func TestSignDeviceCSRRejectsInvalidSignature(t *testing.T) {
	dir := t.TempDir()
	rootCert := filepath.Join(dir, "root.crt")
	rootKey := filepath.Join(dir, "root.key")
	issuingCert := filepath.Join(dir, "issuing.crt")
	issuingKey := filepath.Join(dir, "issuing.key")
	now := time.Now()
	if err := InitCA(rootCert, rootKey, issuingCert, issuingKey, now); err != nil {
		t.Fatal(err)
	}
	issuer, err := LoadIssuer(issuingCert, issuingKey, rootCert)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	csrDER[len(csrDER)-1] ^= 0xff
	if _, _, err := issuer.SignDeviceCSR(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}),
		"0190f5be-6c00-7000-8000-000000000010", now,
	); err == nil {
		t.Fatal("invalid CSR signature accepted")
	}
}
