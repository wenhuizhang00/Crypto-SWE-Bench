package main

// RSA-OAEP-SHA256 data-key wrapping (reference).

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

func wrapKey(publicKeyPem []byte, dek []byte) ([]byte, error) {
	block, _ := pem.Decode(publicKeyPem)
	if block == nil {
		return nil, errors.New("invalid PEM public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid SPKI public key")
	}
	key, ok := parsed.(*rsa.PublicKey)
	if !ok || key.N.BitLen() < 2048 {
		return nil, errors.New("RSA key of at least 2048 bits required")
	}
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, key, dek, nil)
}

func unwrapKey(privateKeyPem []byte, wrapped []byte) ([]byte, error) {
	block, _ := pem.Decode(privateKeyPem)
	if block == nil {
		return nil, errors.New("invalid PEM private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid PKCS#8 private key")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("RSA private key required")
	}
	return rsa.DecryptOAEP(sha256.New(), nil, key, wrapped, nil)
}
