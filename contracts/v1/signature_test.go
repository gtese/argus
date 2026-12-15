package v1

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"testing"
)

func TestVerifyBatchSignatureUsesDecodedHashBytes(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	publicPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	hash := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	digest, err := BatchHashBytes(hash)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyBatchSignature(publicPEM, hash, base64.StdEncoding.EncodeToString(sig)); err != nil {
		t.Fatalf("VerifyBatchSignature() error = %v", err)
	}
	wrongHash := "ff112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	if err := VerifyBatchSignature(publicPEM, wrongHash, base64.StdEncoding.EncodeToString(sig)); err == nil {
		t.Fatal("signature verified for the wrong digest")
	}
}
