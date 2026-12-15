package v1

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
)

// BatchHashBytes decodes the canonical 32-byte batch hash. Device signatures
// are applied directly to these bytes so server and agent share one contract.
func BatchHashBytes(batchHash string) ([]byte, error) {
	raw, err := hex.DecodeString(batchHash)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("batch_hash must be 64 hexadecimal characters")
	}
	return raw, nil
}

// VerifyBatchSignature verifies a base64 ASN.1 signature over BatchHashBytes.
func VerifyBatchSignature(publicKeyPEM, batchHash, signatureB64 string) error {
	digest, err := BatchHashBytes(batchHash)
	if err != nil {
		return err
	}
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil || block.Type != "PUBLIC KEY" {
		return errors.New("invalid public key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	switch pub := key.(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(pub, digest, sig) {
			return errors.New("signature mismatch")
		}
		return nil
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, sig); err != nil {
			return fmt.Errorf("signature mismatch: %w", err)
		}
		return nil
	default:
		return errors.New("unsupported public key")
	}
}
