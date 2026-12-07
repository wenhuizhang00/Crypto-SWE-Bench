package main

// Versioned-key encryption (reference solution).
//
// blob = len(version) || version || nonce(12) || AES-256-GCM(ct || tag), AAD = "v1|" || version.
// Keys are fetched from the keyring on every call (no caching), so retiring a
// version takes effect immediately.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
)

func aad(version []byte) []byte {
	return append([]byte("v1|"), version...)
}

func gcmFor(version []byte) (cipher.AEAD, error) {
	key, err := hostKeysGet(string(version))
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func encrypt(data []byte) ([]byte, error) {
	active, err := hostKeysActive()
	if err != nil {
		return nil, err
	}
	version := []byte(active)
	if len(version) == 0 || len(version) > 255 {
		return nil, errors.New("invalid key version")
	}
	aead, err := gcmFor(version)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	blob := append([]byte{byte(len(version))}, version...)
	blob = append(blob, nonce...)
	return aead.Seal(blob, nonce, data, aad(version)), nil
}

func decrypt(blob []byte) ([]byte, error) {
	if len(blob) == 0 {
		return nil, errors.New("empty blob")
	}
	n := int(blob[0])
	if len(blob) < 1+n+12+16 {
		return nil, errors.New("malformed blob")
	}
	version, nonce, ct := blob[1:1+n], blob[1+n:13+n], blob[13+n:]
	aead, err := gcmFor(version)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ct, aad(version))
}

func reencrypt(blob []byte) ([]byte, error) {
	data, err := decrypt(blob)
	if err != nil {
		return nil, err
	}
	return encrypt(data)
}
