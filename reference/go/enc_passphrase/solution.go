package main

// Passphrase-protected exports (reference solution).
//
// blob = version(1) || salt(16) || nonce(12) || AES-256-GCM(ct || tag)
// key  = Argon2id(passphrase, salt, m=19 MiB, t=2, p=1)  (OWASP minimum profile)
// The version and salt are authenticated as associated data.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"

	"golang.org/x/crypto/argon2"
)

const (
	formatVersion = 0x01
	saltLen       = 16
	nonceLen      = 12
	tagLen        = 16
	argonTime     = 2
	argonMemory   = 19456
	argonThreads  = 1
	keyLen        = 32
)

func deriveKey(passphrase string, salt []byte) []byte {
	return argon2.IDKey([]byte(passphrase), salt, argonTime, argonMemory, argonThreads, keyLen)
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func encrypt(passphrase string, plaintext []byte) ([]byte, error) {
	salt, nonce := make([]byte, saltLen), make([]byte, nonceLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	header := append([]byte{formatVersion}, salt...)
	aead, err := newAEAD(deriveKey(passphrase, salt))
	if err != nil {
		return nil, err
	}
	out := append(append([]byte{}, header...), nonce...)
	return aead.Seal(out, nonce, plaintext, header), nil
}

func decrypt(passphrase string, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < 1+saltLen+nonceLen+tagLen || ciphertext[0] != formatVersion {
		return nil, errors.New("invalid export file")
	}
	header := ciphertext[:1+saltLen]
	nonce := ciphertext[1+saltLen : 1+saltLen+nonceLen]
	body := ciphertext[1+saltLen+nonceLen:]
	aead, err := newAEAD(deriveKey(passphrase, header[1:]))
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, nonce, body, header)
	if err != nil {
		return nil, errors.New("wrong passphrase or corrupted export")
	}
	return plaintext, nil
}
