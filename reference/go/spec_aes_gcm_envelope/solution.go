package main

// AES-256-GCM envelope (reference): 0x01 || nonce(12) || ciphertext || tag(16), AAD = 0x01 || aad.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
)

const (
	envelopeVersion = 0x01
	nonceSize       = 12
	tagSize         = 16
)

func newAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("AES-256-GCM needs a 32-byte key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func seal(key []byte, plaintext []byte, aad []byte) ([]byte, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	envelope := append([]byte{envelopeVersion}, nonce...)
	return aead.Seal(envelope, nonce, plaintext, append([]byte{envelopeVersion}, aad...)), nil
}

func open(key []byte, envelope []byte, aad []byte) ([]byte, error) {
	if len(envelope) < 1+nonceSize+tagSize || envelope[0] != envelopeVersion {
		return nil, errors.New("invalid envelope")
	}
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, envelope[1:1+nonceSize], envelope[1+nonceSize:], append([]byte{envelopeVersion}, aad...))
}
