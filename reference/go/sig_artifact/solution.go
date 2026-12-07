package main

// Detached signatures for release artifacts (reference solution): Ed25519.
//
// Public keys are PEM SubjectPublicKeyInfo, private keys PEM PKCS#8.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

func generateKeypair() ([]byte, []byte, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), nil
}

func sign(privateKey []byte, data []byte) ([]byte, error) {
	block, _ := pem.Decode(privateKey)
	if block == nil {
		return nil, errors.New("invalid private key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid private key")
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("unsupported key type")
	}
	return ed25519.Sign(priv, data), nil
}

func verify(publicKey []byte, data []byte, signature []byte) (bool, error) {
	block, _ := pem.Decode(publicKey)
	if block == nil {
		return false, nil
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return false, nil
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return false, nil
	}
	if err := ed25519.VerifyWithOptions(pub, data, signature, &ed25519.Options{}); err != nil {
		return false, nil
	}
	return true, nil
}
