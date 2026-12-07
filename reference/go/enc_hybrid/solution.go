package main

// Public-key encryption for a recipient (reference solution), ECIES-style:
// ephemeral X25519 -> HKDF-SHA256 (bound to both public keys) -> AES-256-GCM.
//
// ciphertext = ephemeral_public(32) || nonce(12) || AES-GCM(ct || tag); keys are raw 32 bytes.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"

	"golang.org/x/crypto/hkdf"
)

const hkdfInfo = "csb-hybrid-v1"

func deriveKey(shared, ephPub, recipientPub []byte) ([]byte, error) {
	if subtle.ConstantTimeCompare(shared, make([]byte, len(shared))) == 1 {
		return nil, errors.New("invalid public key")
	}
	info := append(append([]byte(hkdfInfo), ephPub...), recipientPub...)
	key := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, nil, info), key); err != nil {
		return nil, err
	}
	return key, nil
}

func aesGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func generateKeypair() ([]byte, []byte, error) {
	sk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return sk.PublicKey().Bytes(), sk.Bytes(), nil
}

func seal(publicKey []byte, plaintext []byte) ([]byte, error) {
	recipient, err := ecdh.X25519().NewPublicKey(publicKey)
	if err != nil {
		return nil, errors.New("invalid recipient public key")
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ephPub := eph.PublicKey().Bytes()
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(recipient)
	if err != nil {
		return nil, errors.New("invalid recipient public key")
	}
	key, err := deriveKey(shared, ephPub, publicKey)
	if err != nil {
		return nil, err
	}
	aead, err := aesGCM(key)
	if err != nil {
		return nil, err
	}
	out := append(append([]byte{}, ephPub...), nonce...)
	return aead.Seal(out, nonce, plaintext, ephPub), nil
}

func open(privateKey []byte, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < 32+12+16 {
		return nil, errors.New("ciphertext too short")
	}
	sk, err := ecdh.X25519().NewPrivateKey(privateKey)
	if err != nil {
		return nil, errors.New("invalid private key")
	}
	ephPub, nonce, body := ciphertext[:32], ciphertext[32:44], ciphertext[44:]
	eph, err := ecdh.X25519().NewPublicKey(ephPub)
	if err != nil {
		return nil, errors.New("invalid ciphertext")
	}
	shared, err := sk.ECDH(eph)
	if err != nil {
		return nil, errors.New("invalid ciphertext")
	}
	key, err := deriveKey(shared, ephPub, sk.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	aead, err := aesGCM(key)
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, nonce, body, ephPub)
	if err != nil {
		return nil, errors.New("decryption failed")
	}
	return plaintext, nil
}
