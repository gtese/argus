package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

var deviceIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type Issuer struct {
	certificate *x509.Certificate
	key         crypto.Signer
	caPEM       []byte
}

func InitCA(rootCertPath, rootKeyPath, issuingCertPath, issuingKeyPath string, now time.Time) error {
	for _, path := range []string{rootCertPath, rootKeyPath, issuingCertPath, issuingKeyPath} {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("refusing to overwrite %s", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	rootTemplate := &x509.Certificate{
		SerialNumber: randomSerial(), Subject: pkix.Name{CommonName: "Argus Root CA", Organization: []string{"Argus"}},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true, MaxPathLen: 1,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		return err
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return err
	}
	issuingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	issuingTemplate := &x509.Certificate{
		SerialNumber: randomSerial(), Subject: pkix.Name{CommonName: "Argus Device Issuing CA", Organization: []string{"Argus"}},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(3, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true, MaxPathLen: 0, MaxPathLenZero: true,
	}
	issuingDER, err := x509.CreateCertificate(rand.Reader, issuingTemplate, rootCert, &issuingKey.PublicKey, rootKey)
	if err != nil {
		return err
	}
	if err := writePEM(rootCertPath, "CERTIFICATE", rootDER, 0644); err != nil {
		return err
	}
	if err := writeKey(rootKeyPath, rootKey, 0600); err != nil {
		return err
	}
	if err := writePEM(issuingCertPath, "CERTIFICATE", issuingDER, 0644); err != nil {
		return err
	}
	return writeKey(issuingKeyPath, issuingKey, 0600)
}

func LoadIssuer(issuingCertPath, issuingKeyPath, rootCertPath string) (*Issuer, error) {
	certPEM, err := os.ReadFile(issuingCertPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(issuingKeyPath)
	if err != nil {
		return nil, err
	}
	rootPEM, err := os.ReadFile(rootCertPath)
	if err != nil {
		return nil, err
	}
	certBlock, _ := pem.Decode(certPEM)
	keyBlock, _ := pem.Decode(keyPEM)
	rootBlock, _ := pem.Decode(rootPEM)
	if certBlock == nil || keyBlock == nil || rootBlock == nil {
		return nil, errors.New("invalid CA PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, err
	}
	rootCert, err := x509.ParseCertificate(rootBlock.Bytes)
	if err != nil {
		return nil, err
	}
	if !rootCert.IsCA || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("issuer certificates are not certificate authorities")
	}
	if err := cert.CheckSignatureFrom(rootCert); err != nil {
		return nil, fmt.Errorf("issuing CA is not signed by root CA: %w", err)
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := parsedKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("CA key is not a signer")
	}
	return &Issuer{
		certificate: cert,
		key:         signer,
		// Enrollment clients verify the first certificate directly against the
		// issued device certificate. Put the leaf's issuer first while retaining
		// the root so TLS and other consumers receive the complete chain.
		caPEM: append(append([]byte{}, certPEM...), rootPEM...),
	}, nil
}

func (i *Issuer) CAPEM() []byte { return append([]byte(nil), i.caPEM...) }

func (i *Issuer) PublicKeyFromCSR(csrPEM []byte) (string, error) {
	csr, err := parseCSR(csrPEM)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

func (i *Issuer) SignDeviceCSR(csrPEM []byte, deviceID string, now time.Time) (certPEM []byte, fingerprint string, err error) {
	if !deviceIDPattern.MatchString(deviceID) {
		return nil, "", errors.New("invalid device id")
	}
	csr, err := parseCSR(csrPEM)
	if err != nil {
		return nil, "", err
	}
	deviceURI, _ := url.Parse("urn:argus:device:" + deviceID)
	template := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: deviceID, Organization: []string{"Argus Device"}},
		URIs:         []*url.URL{deviceURI},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.AddDate(0, 0, 90),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		AuthorityKeyId:        i.certificate.SubjectKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, i.certificate, csr.PublicKey, i.key)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(der)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), hex.EncodeToString(sum[:]), nil
}

func parseCSR(csrPEM []byte) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, errors.New("invalid CSR signature")
	}
	switch key := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if key.Curve != elliptic.P256() && key.Curve != elliptic.P384() && key.Curve != elliptic.P521() {
			return nil, errors.New("unsupported EC curve")
		}
	case *rsa.PublicKey:
		if key.N.BitLen() < 2048 {
			return nil, errors.New("RSA key must be at least 2048 bits")
		}
	default:
		return nil, errors.New("unsupported public key type")
	}
	return csr, nil
}

func randomSerial() *big.Int {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return big.NewInt(time.Now().UnixNano())
	}
	if n.Sign() == 0 {
		return big.NewInt(1)
	}
	return n
}

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode)
}

func writeKey(path string, key crypto.Signer, mode os.FileMode) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	return writePEM(path, "PRIVATE KEY", der, mode)
}
