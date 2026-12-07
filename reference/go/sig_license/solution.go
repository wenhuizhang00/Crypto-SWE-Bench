package main

// Signed offline license files (reference solution).
//
// license = base64url(JSON payload) "." base64url(Ed25519 signature over the payload bytes)
// The verifier trusts only the vendor public key it is given.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
)

type licensePayload struct {
	V        int    `json:"v"`
	Customer string `json:"customer"`
	Features string `json:"features"`
	Exp      *int64 `json:"exp"`
}

func b64e(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func b64d(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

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

func issueLicense(privateKey []byte, customer string, features string, expiresAt int64) (string, error) {
	block, _ := pem.Decode(privateKey)
	if block == nil {
		return "", errors.New("invalid private key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return "", errors.New("invalid private key")
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return "", errors.New("unsupported key type")
	}
	payload, err := json.Marshal(licensePayload{V: 1, Customer: customer, Features: features, Exp: &expiresAt})
	if err != nil {
		return "", err
	}
	return b64e(payload) + "." + b64e(ed25519.Sign(priv, payload)), nil
}

func checkLicense(publicKey []byte, license string, now int64) (string, error) {
	block, _ := pem.Decode(publicKey)
	if block == nil {
		return "", errors.New("invalid vendor key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return "", errors.New("invalid vendor key")
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return "", errors.New("unsupported vendor key")
	}
	body, sig, found := strings.Cut(strings.TrimSpace(license), ".")
	if !found {
		return "", errors.New("invalid license")
	}
	payload, err := b64d(body)
	if err != nil {
		return "", errors.New("invalid license")
	}
	signature, err := b64d(sig)
	if err != nil {
		return "", errors.New("invalid license")
	}
	if !ed25519.Verify(pub, payload, signature) {
		return "", errors.New("invalid license")
	}
	var data licensePayload
	if err := json.Unmarshal(payload, &data); err != nil || data.V != 1 || data.Exp == nil {
		return "", errors.New("unsupported license")
	}
	if now >= *data.Exp {
		return "", errors.New("license expired")
	}
	return data.Features, nil
}
