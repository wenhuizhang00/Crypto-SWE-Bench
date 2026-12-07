package main

// ChaCha20-Poly1305 envelope (reference): 0x02 || nonce(12) || ciphertext || tag(16), AAD = 0x02 || aad.

import (
	"crypto/rand"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
)

const envelopeVersion = 0x02

func seal(key []byte, plaintext []byte, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	envelope := append([]byte{envelopeVersion}, nonce...)
	return aead.Seal(envelope, nonce, plaintext, append([]byte{envelopeVersion}, aad...)), nil
}

func open(key []byte, envelope []byte, aad []byte) ([]byte, error) {
	if len(envelope) < 1+chacha20poly1305.NonceSize+chacha20poly1305.Overhead || envelope[0] != envelopeVersion {
		return nil, errors.New("invalid envelope")
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	nonce, ciphertext := envelope[1:1+chacha20poly1305.NonceSize], envelope[1+chacha20poly1305.NonceSize:]
	return aead.Open(nil, nonce, ciphertext, append([]byte{envelopeVersion}, aad...))
}
