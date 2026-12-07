package main

// Field-level encryption bound to its record (reference solution).
//
// AES-256-GCM, random nonce; the (table, record_id, field) triple is authenticated
// as associated data, so a ciphertext copied into another row/column fails.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"unicode/utf8"
)

const formatVersion = 0x01

func fieldKey() ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(os.Getenv("FIELD_ENCRYPTION_KEY"))
	if err != nil {
		return nil, errors.New("FIELD_ENCRYPTION_KEY is not valid base64")
	}
	if len(key) != 32 {
		return nil, errors.New("FIELD_ENCRYPTION_KEY must be 32 bytes")
	}
	return key, nil
}

func newAEAD() (cipher.AEAD, error) {
	key, err := fieldKey()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func associatedData(table, recordId, field string) ([]byte, error) {
	for _, s := range []string{table, recordId, field} {
		// json.Marshal replaces invalid UTF-8, which would make distinct contexts collide.
		if !utf8.ValidString(s) {
			return nil, errors.New("table, record id and field must be valid UTF-8")
		}
	}
	ctx, err := json.Marshal([]string{table, recordId, field})
	if err != nil {
		return nil, err
	}
	return append([]byte{formatVersion}, ctx...), nil
}

func encryptField(table string, recordId string, field string, value []byte) ([]byte, error) {
	aead, err := newAEAD()
	if err != nil {
		return nil, err
	}
	aad, err := associatedData(table, recordId, field)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte{formatVersion}, nonce...)
	return aead.Seal(out, nonce, value, aad), nil
}

func decryptField(table string, recordId string, field string, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < 29 || ciphertext[0] != formatVersion {
		return nil, errors.New("invalid ciphertext")
	}
	aead, err := newAEAD()
	if err != nil {
		return nil, err
	}
	aad, err := associatedData(table, recordId, field)
	if err != nil {
		return nil, err
	}
	value, err := aead.Open(nil, ciphertext[1:13], ciphertext[13:], aad)
	if err != nil {
		return nil, errors.New("ciphertext is not authentic for this field")
	}
	return value, nil
}
