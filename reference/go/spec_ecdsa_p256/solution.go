package main

// ECDSA P-256 / SHA-256 with DER signatures (reference).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

func sign(privateKeyPem []byte, message []byte) ([]byte, error) {
	block, _ := pem.Decode(privateKeyPem)
	if block == nil {
		return nil, errors.New("invalid PEM private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid PKCS#8 private key")
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("P-256 key required")
	}
	digest := sha256.Sum256(message)
	return ecdsa.SignASN1(rand.Reader, key, digest[:])
}

func verify(publicKeyPem []byte, message []byte, signatureDer []byte) (bool, error) {
	block, _ := pem.Decode(publicKeyPem)
	if block == nil {
		return false, errors.New("invalid PEM public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return false, errors.New("invalid SPKI public key")
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return false, nil
	}
	digest := sha256.Sum256(message)
	return ecdsa.VerifyASN1(key, digest[:], signatureDer), nil
}
