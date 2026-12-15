package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gtese/argus/agent/internal/state"
	v1 "github.com/gtese/argus/contracts/v1"
)

func makeCA(t *testing.T, commonName string) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func makeCertificate(t *testing.T, cn string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, isServer bool) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if isServer {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key
}

func TestUploaderUsesMutualTLSAndSignedBatch(t *testing.T) {
	serverCA, serverCAKey, serverCAPEM := makeCA(t, "Argus Enterprise Server CA")
	deviceCA, deviceCAKey, deviceCAPEM := makeCA(t, "Argus Device CA")
	serverCertPEM, serverKey := makeCertificate(t, "localhost", serverCA, serverCAKey, true)
	clientCertPEM, clientKey := makeCertificate(t, "device-1", deviceCA, deviceCAKey, false)
	serverKeyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	serverKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: serverKeyDER})
	serverTLSCert, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	clientPool := x509.NewCertPool()
	clientPool.AppendCertsFromPEM(deviceCAPEM)
	serverCAFile := filepath.Join(t.TempDir(), "enterprise-server-ca.crt")
	if err := os.WriteFile(serverCAFile, serverCAPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/agent/v1/events" {
			http.NotFound(w, r)
			return
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != "device-1" {
			http.Error(w, "missing client identity", http.StatusUnauthorized)
			return
		}
		var batch v1.Batch
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			http.Error(w, "bad batch", http.StatusBadRequest)
			return
		}
		if !VerifyBatchSignature(&clientKey.PublicKey, batch) {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accepted":true}`))
	})
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverTLSCert},
		ClientCAs:    clientPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	server.StartTLS()
	defer server.Close()
	batch, err := BuildBatch(testSnapshot(), 1, "", RunOptions{
		DeviceID: "device-1", AgentVersion: "0.1.0", Interval: time.Minute, Key: clientKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewMTLSClient(state.Enrollment{
		DeviceID: "device-1", PrivateKey: clientKey, CertPEM: clientCertPEM, CAPEM: deviceCAPEM,
	}, serverCAFile, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := (Uploader{ServerURL: server.URL, Client: client}).Send(context.Background(), batch); err != nil {
		t.Fatal(err)
	}
}

func TestUploaderRejectsInvalidURLAndBatch(t *testing.T) {
	batch, err := BuildBatch(testSnapshot(), 1, "", RunOptions{
		DeviceID: "device-1", AgentVersion: "v", Interval: time.Minute, Key: mustTestKey(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	batch.Events = nil
	if err := (Uploader{ServerURL: "https://sec.tri.local:8443", Client: http.DefaultClient}).Send(context.Background(), batch); err == nil || !strings.Contains(err.Error(), "invalid batch") {
		t.Fatalf("error = %v, want invalid batch", err)
	}
}

func mustTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
