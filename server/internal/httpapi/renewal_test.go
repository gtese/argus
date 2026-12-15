package httpapi

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/gtese/argus/server/internal/store"
)

func enrollForRenewalTest(t *testing.T, env *testEnv) (string, string, string) {
	t.Helper()
	const token = "renewal-test-token"
	hash := sha256.Sum256([]byte(token))
	if err := env.store.CreateEnrollmentToken(t.Context(), store.EnrollmentToken{
		TokenHash: hex.EncodeToString(hash[:]), Label: "renew",
		ExpiresAt: env.now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	_, csr := makeCSR(t)
	resp := perform(t, env.agent, http.MethodPost, "/agent/v1/enroll", map[string]any{
		"token": token, "csr_pem": csr, "hostname": "renew-host",
		"ip": "172.16.50.135", "agent_version": "0.3.0",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enroll status = %d", resp.StatusCode)
	}
	var enrolled struct {
		DeviceID string `json:"device_id"`
		CertPEM  string `json:"certificate_pem"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&enrolled); err != nil {
		t.Fatal(err)
	}
	return enrolled.DeviceID, csr, enrolled.CertPEM
}

func renewalHeaders(deviceID string) map[string]string {
	return map[string]string{
		"X-Argus-Client-Verify": "SUCCESS",
		"X-Argus-Client-CN":     "CN=" + deviceID,
	}
}

func TestDeviceRenewalKeepsIdentityAndUpdatesPublicKey(t *testing.T) {
	env := newTestEnv(t)
	deviceID, _, _ := enrollForRenewalTest(t, env)
	before, err := env.store.GetDevice(t.Context(), deviceID)
	if err != nil {
		t.Fatal(err)
	}
	newKey, csr := makeCSR(t)
	resp := perform(t, env.agent, http.MethodPost, "/agent/v1/renew",
		map[string]any{"csr_pem": csr}, renewalHeaders(deviceID))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("renew status = %d", resp.StatusCode)
	}
	var body struct {
		DeviceID string `json:"device_id"`
		CertPEM  string `json:"certificate_pem"`
		CAPEM    string `json:"ca_certificate_pem"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.DeviceID != deviceID {
		t.Fatalf("device id = %q, want %q", body.DeviceID, deviceID)
	}
	block, _ := pem.Decode([]byte(body.CertPEM))
	if block == nil {
		t.Fatal("renewal response has no certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != deviceID {
		t.Fatalf("CN = %q, want %q", cert.Subject.CommonName, deviceID)
	}
	if !cert.NotAfter.Equal(env.now.AddDate(0, 0, 90)) {
		t.Fatalf("NotAfter = %s", cert.NotAfter)
	}
	if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&newKey.PublicKey) {
		t.Fatal("renewed certificate does not contain the locally generated public key")
	}
	after, err := env.store.GetDevice(t.Context(), deviceID)
	if err != nil {
		t.Fatal(err)
	}
	if after.CertificateFingerprint == before.CertificateFingerprint {
		t.Fatal("certificate fingerprint was not updated")
	}
}

func TestDeviceRenewalRequiresVerifiedIdentity(t *testing.T) {
	env := newTestEnv(t)
	deviceID, _, _ := enrollForRenewalTest(t, env)
	_, csr := makeCSR(t)
	cases := []struct {
		name    string
		headers map[string]string
	}{
		{"missing", nil},
		{"not verified", map[string]string{"X-Argus-Client-Verify": "FAILED", "X-Argus-Client-CN": "CN=" + deviceID}},
		{"wrong device", map[string]string{"X-Argus-Client-Verify": "SUCCESS", "X-Argus-Client-CN": "CN=0190f5be-6c00-7000-8000-000000000099"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := perform(t, env.agent, http.MethodPost, "/agent/v1/renew",
				map[string]any{"csr_pem": csr}, tc.headers)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", resp.StatusCode)
			}
		})
	}
}

func TestDeviceRenewalRejectsDifferentClientCertificateForSameCN(t *testing.T) {
	env := newTestEnv(t)
	deviceID, _, _ := enrollForRenewalTest(t, env)
	_, otherCertPEM, _ := enrollForRenewalTest(t, env)
	_, csr := makeCSR(t)
	headers := renewalHeaders(deviceID)
	headers["X-Argus-Client-Cert"] = url.PathEscape(otherCertPEM)
	resp := perform(t, env.agent, http.MethodPost, "/agent/v1/renew",
		map[string]any{"csr_pem": csr}, headers)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
}
