package enroll

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEnrollGeneratesCSRAndAcceptsIssuedCertificate(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Argus Test CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/agent/v1/enroll" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var req Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.Token != "one-time-token" || req.Hostname != "trivm135" || req.AgentVersion != "test-version" {
			t.Errorf("unexpected request: %+v", req)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		block, _ := pem.Decode([]byte(req.CSRPEM))
		if block == nil {
			t.Error("request did not contain a PEM CSR")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil || csr.CheckSignature() != nil {
			t.Errorf("invalid CSR: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		leafTemplate := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: "device-abc"},
			NotBefore:    now.Add(-time.Minute),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, csr.PublicKey, caKey)
		if err != nil {
			t.Errorf("sign CSR: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
		_ = json.NewEncoder(w).Encode(Response{
			DeviceID:         "device-abc",
			Role:             "gateway",
			CertificatePEM:   string(leafPEM),
			CACertificatePEM: string(caPEM),
		})
	}))
	defer server.Close()

	result, err := (Enroller{ServerURL: server.URL, Version: "test-version", Client: server.Client()}).
		Enroll(context.Background(), "one-time-token", "trivm135", "172.16.50.135")
	if err != nil {
		t.Fatal(err)
	}
	if result.DeviceID != "device-abc" {
		t.Fatalf("device ID = %q", result.DeviceID)
	}
	if result.Role != "gateway" {
		t.Fatalf("role = %q", result.Role)
	}
	if !strings.Contains(string(result.CertPEM), "BEGIN CERTIFICATE") {
		t.Fatalf("certificate missing: %q", result.CertPEM)
	}
}

func TestEnrollRejectsNonHTTPServerBeforeGeneratingKey(t *testing.T) {
	_, err := (Enroller{ServerURL: "http://example.test", Version: "v"}).
		Enroll(context.Background(), "token", "host", "127.0.0.1")
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("error = %v, want https validation", err)
	}
}
