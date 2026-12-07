package main

// Ed25519 with raw keys (reference).

import (
	"crypto/ed25519"
	"errors"
)

func sign(privateKey []byte, message []byte) ([]byte, error) {
	if len(privateKey) != ed25519.SeedSize {
		return nil, errors.New("private key must be a 32-byte seed")
	}
	return ed25519.Sign(ed25519.NewKeyFromSeed(privateKey), message), nil
}

func verify(publicKey []byte, message []byte, signature []byte) (ok bool, err error) {
	if len(publicKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return false, nil
	}
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return ed25519.Verify(publicKey, message, signature), nil
}
