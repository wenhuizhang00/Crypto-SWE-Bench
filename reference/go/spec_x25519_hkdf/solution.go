package main

// X25519 + HKDF-SHA256 (reference).

import (
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"

	"golang.org/x/crypto/hkdf"
)

func derive(privateKey []byte, peerPublic []byte, info []byte) ([]byte, error) {
	priv, err := ecdh.X25519().NewPrivateKey(privateKey)
	if err != nil {
		return nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(peerPublic)
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(shared, make([]byte, len(shared))) == 1 {
		return nil, errors.New("all-zero shared secret")
	}
	return hkdfSHA256(shared, info, 32)
}

func hkdfSHA256(ikm []byte, info []byte, length int) ([]byte, error) {
	key := make([]byte, length)
	if _, err := io.ReadFull(hkdf.New(sha256.New, ikm, nil, info), key); err != nil {
		return nil, err
	}
	return key, nil
}
