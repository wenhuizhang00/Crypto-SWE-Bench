package main

// Envelope encryption with the managed KMS (reference solution).
//
// Each document gets a fresh data key from hostKmsGenerateDataKey; only the wrapped
// key is stored. The object id is bound both as KMS encryption context and as
// AES-GCM associated data, so records cannot be swapped between objects.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
)

type objectRecord struct {
	V     int    `json:"v"`
	Key   []byte `json:"key"`
	Nonce []byte `json:"nonce"`
	Ct    []byte `json:"ct"`
}

func encryptionContext(objectID string) string {
	return "object-vault:v1:" + objectID
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func putObject(objectId string, data []byte) error {
	dek, wrapped, err := hostKmsGenerateDataKey(os.Getenv("KMS_KEY_ID"), encryptionContext(objectId))
	if err != nil {
		return err
	}
	aead, err := newGCM(dek)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ct := aead.Seal(nil, nonce, data, []byte(encryptionContext(objectId)))
	record, err := json.Marshal(objectRecord{V: 1, Key: wrapped, Nonce: nonce, Ct: ct})
	if err != nil {
		return err
	}
	return hostStorePut("obj:"+objectId, record)
}

func getObject(objectId string) ([]byte, error) {
	raw, err := hostStoreGet("obj:" + objectId)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, errors.New("object not found")
	}
	var record objectRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return nil, errors.New("malformed record")
	}
	if record.V != 1 {
		return nil, errors.New("unsupported record version")
	}
	dek, err := hostKmsDecrypt(record.Key, encryptionContext(objectId))
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	if len(record.Nonce) != aead.NonceSize() {
		return nil, errors.New("malformed record")
	}
	return aead.Open(nil, record.Nonce, record.Ct, []byte(encryptionContext(objectId)))
}
