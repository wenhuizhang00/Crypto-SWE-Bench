package main

// Protect application data at rest (reference solution).
//
// Format: version(1) || nonce(12) || AES-256-GCM(ciphertext || tag), with the
// version byte authenticated as associated data. Random 96-bit nonces are safe
// across restarts and replicas for far more messages than this service writes.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
)

const (
	formatVersion = 0x01
	nonceLen      = 12
	tagLen        = 16
)

func dataKey() ([]byte, error) {
	raw := os.Getenv("APP_DATA_KEY")
	if raw == "" {
		return nil, errors.New("APP_DATA_KEY is not configured")
	}
	key, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, errors.New("APP_DATA_KEY is not valid base64")
	}
	if len(key) != 32 {
		return nil, errors.New("APP_DATA_KEY must decode to 32 bytes")
	}
	return key, nil
}

func newAEAD() (cipher.AEAD, error) {
	key, err := dataKey()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func encrypt(plaintext []byte) ([]byte, error) {
	aead, err := newAEAD()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	header := []byte{formatVersion}
	out := make([]byte, 0, len(header)+nonceLen+len(plaintext)+tagLen)
	out = append(append(out, header...), nonce...)
	return aead.Seal(out, nonce, plaintext, header), nil
}

func decrypt(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < 1+nonceLen+tagLen || ciphertext[0] != formatVersion {
		return nil, errors.New("invalid ciphertext")
	}
	aead, err := newAEAD()
	if err != nil {
		return nil, err
	}
	nonce := ciphertext[1 : 1+nonceLen]
	plaintext, err := aead.Open(nil, nonce, ciphertext[1+nonceLen:], ciphertext[:1])
	if err != nil {
		return nil, errors.New("ciphertext is not authentic")
	}
	return plaintext, nil
}
