package main

// Session keys from X25519 (reference solution).
//
// session = HKDF-SHA256(ikm = X25519(sk, peer), salt = SHA-256(transcript),
//                       info = "csb-session-v1" || min(pkA, pkB) || max(pkA, pkB))
// Raw 32-byte keys. Small-order peer keys (all-zero shared secret) are rejected.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"

	"golang.org/x/crypto/hkdf"
)

func generateKeypair() ([]byte, []byte, error) {
	sk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return sk.PublicKey().Bytes(), sk.Bytes(), nil
}

func deriveSessionKey(privateKey []byte, peerPublicKey []byte, transcript []byte) ([]byte, error) {
	if len(privateKey) != 32 || len(peerPublicKey) != 32 {
		return nil, errors.New("X25519 keys must be 32 bytes")
	}
	sk, err := ecdh.X25519().NewPrivateKey(privateKey)
	if err != nil {
		return nil, errors.New("invalid private key")
	}
	peer, err := ecdh.X25519().NewPublicKey(peerPublicKey)
	if err != nil {
		return nil, errors.New("invalid peer public key")
	}
	// ECDH refuses small-order peer keys (all-zero shared secret).
	shared, err := sk.ECDH(peer)
	if err != nil {
		return nil, errors.New("invalid peer public key")
	}
	return sessionKey(shared, sk.PublicKey().Bytes(), peerPublicKey, transcript)
}

func sessionKey(shared, mine, peer, transcript []byte) ([]byte, error) {
	lo, hi := mine, peer
	if bytes.Compare(lo, hi) > 0 {
		lo, hi = hi, lo
	}
	info := append(append([]byte("csb-session-v1"), lo...), hi...)
	salt := sha256.Sum256(transcript)
	key := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, salt[:], info), key); err != nil {
		return nil, err
	}
	return key, nil
}
