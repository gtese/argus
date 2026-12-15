package renew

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

	"github.com/gtese/argus/agent/internal/state"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T, now time.Time) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test issuing CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func signDevice(t *testing.T, ca testCA, deviceID string, pub *ecdsa.PublicKey, notBefore, notAfter time.Time, usage x509.ExtKeyUsage) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: deviceID},
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func setupEnrollment(t *testing.T, now time.Time) (*state.Store, state.Enrollment, testCA) {
	t.Helper()
	ca := newTestCA(t, now)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const deviceID = "0190f5be-6c00-7000-8000-000000000010"
	certPEM := signDevice(t, ca, deviceID, &key.PublicKey, now.Add(-time.Minute), now.Add(10*24*time.Hour), x509.ExtKeyUsageClientAuth)
	store := state.New(t.TempDir())
	if err := store.SaveEnrollment(deviceID, key, certPEM, ca.pem); err != nil {
		t.Fatal(err)
	}
	enrollment, err := store.LoadEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	return store, enrollment, ca
}

func TestNeedsRenewalBoundary(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	ca := newTestCA(t, now)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, tc := range []struct {
		name string
		life time.Duration
		want bool
	}{
		{"outside window", 30*24*time.Hour + time.Second, false},
		{"at boundary", 30 * 24 * time.Hour, true},
		{"inside window", 29 * 24 * time.Hour, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := signDevice(t, ca, "device", &key.PublicKey, now.Add(-time.Hour), now.Add(tc.life), x509.ExtKeyUsageClientAuth)
			got, _, err := NeedsRenewal(cert, now)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("NeedsRenewal() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRenewReplacesEnrollmentWithLocallyGeneratedKey(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	store, current, ca := setupEnrollment(t, now)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/agent/v1/renew" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var req struct {
			CSRPEM string `json:"csr_pem"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		block, _ := pem.Decode([]byte(req.CSRPEM))
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil || csr.CheckSignature() != nil {
			http.Error(w, "bad csr", http.StatusBadRequest)
			return
		}
		pub := csr.PublicKey.(*ecdsa.PublicKey)
		cert := signDevice(t, ca, current.DeviceID, pub, now.Add(-time.Minute), now.Add(90*24*time.Hour), x509.ExtKeyUsageClientAuth)
		_ = json.NewEncoder(w).Encode(Response{DeviceID: current.DeviceID, CertificatePEM: string(cert), CACertificatePEM: string(ca.pem)})
	}))
	defer server.Close()
	renewed, err := Renew(context.Background(), current, store, server.Client(), server.URL, now)
	if err != nil {
		t.Fatal(err)
	}
	if renewed.PrivateKey.Equal(current.PrivateKey) {
		t.Fatal("renewal reused the old private key")
	}
	persisted, err := store.LoadEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	if persisted.PrivateKey.Equal(current.PrivateKey) || string(persisted.CertPEM) != string(renewed.CertPEM) {
		t.Fatal("renewed enrollment was not persisted")
	}
}

func TestRenewRejectsInvalidResponseWithoutChangingState(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		cn     string
		signer bool
		usage  x509.ExtKeyUsage
	}{
		{"wrong identity", "0190f5be-6c00-7000-8000-000000000099", true, x509.ExtKeyUsageClientAuth},
		{"wrong issuer", "device", false, x509.ExtKeyUsageClientAuth},
		{"wrong usage", "device", true, x509.ExtKeyUsageServerAuth},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, current, ca := setupEnrollment(t, now)
			otherCA := newTestCA(t, now)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					CSRPEM string `json:"csr_pem"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				block, _ := pem.Decode([]byte(req.CSRPEM))
				csr, _ := x509.ParseCertificateRequest(block.Bytes)
				cn := tc.cn
				if cn == "device" {
					cn = current.DeviceID
				}
				signer := ca
				if !tc.signer {
					signer = otherCA
				}
				cert := signDevice(t, signer, cn, csr.PublicKey.(*ecdsa.PublicKey), now.Add(-time.Minute), now.Add(90*24*time.Hour), tc.usage)
				_ = json.NewEncoder(w).Encode(Response{DeviceID: current.DeviceID, CertificatePEM: string(cert), CACertificatePEM: string(ca.pem)})
			}))
			defer server.Close()
			_, err := Renew(context.Background(), current, store, server.Client(), server.URL, now)
			if err == nil || !strings.Contains(err.Error(), "renewed certificate") && !strings.Contains(err.Error(), "identity") && !strings.Contains(err.Error(), "signed") && !strings.Contains(err.Error(), "not valid") {
				t.Fatalf("Renew() error = %v", err)
			}
			after, loadErr := store.LoadEnrollment()
			if loadErr != nil {
				t.Fatal(loadErr)
			}
			if string(after.CertPEM) != string(current.CertPEM) || !after.PrivateKey.Equal(current.PrivateKey) {
				t.Fatal("failed renewal modified current enrollment")
			}
		})
	}
}
