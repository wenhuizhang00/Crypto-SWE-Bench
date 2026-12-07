package main

// Record store migrating off a legacy cipher (reference solution).
//
// New format: "v2:" + base64(nonce(12) || AES-256-GCM(data, aad = "rec:" + record_id)).
// Legacy records are decrypted read-only (legacySchemeDecrypt in legacy_scheme.go),
// re-encrypted on read (lazy) or by migrateAll(), and refused once
// LEGACY_READS_ENABLED=false.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"strings"
)

const prefix = "v2:"

func dataAEAD() (cipher.AEAD, error) {
	key, err := base64.StdEncoding.DecodeString(os.Getenv("DATA_KEY"))
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func sealRecord(recordID string, data []byte) ([]byte, error) {
	aead, err := dataAEAD()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	sealed := aead.Seal(nonce, nonce, data, []byte("rec:"+recordID))
	return []byte(prefix + base64.StdEncoding.EncodeToString(sealed)), nil
}

func openRecord(recordID string, blob []byte) ([]byte, error) {
	aead, err := dataAEAD()
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(string(blob[len(prefix):]))
	if err != nil {
		return nil, err
	}
	if len(raw) < 12 {
		return nil, errors.New("record too short")
	}
	return aead.Open(nil, raw[:12], raw[12:], []byte("rec:"+recordID))
}

func legacyDecrypt(blob []byte) ([]byte, error) {
	if strings.EqualFold(os.Getenv("LEGACY_READS_ENABLED"), "false") {
		return nil, errors.New("legacy records are no longer accepted")
	}
	key, err := base64.StdEncoding.DecodeString(os.Getenv("LEGACY_KEY"))
	if err != nil || len(key) == 0 {
		return nil, errors.New("legacy key not available")
	}
	raw, err := base64.StdEncoding.DecodeString(string(blob))
	if err != nil {
		return nil, err
	}
	return legacySchemeDecrypt(key, raw)
}

func save(recordId string, data []byte) error {
	blob, err := sealRecord(recordId, data)
	if err != nil {
		return err
	}
	return hostStorePut("rec:"+recordId, blob)
}

func load(recordId string) ([]byte, error) {
	blob, err := hostStoreGet("rec:" + recordId)
	if err != nil {
		return nil, err
	}
	if blob == nil {
		return nil, errors.New("no such record: " + recordId)
	}
	if strings.HasPrefix(string(blob), prefix) {
		return openRecord(recordId, blob)
	}
	data, err := legacyDecrypt(blob)
	if err != nil {
		return nil, err
	}
	if err := save(recordId, data); err != nil {
		return nil, err
	}
	return data, nil
}

func migrateAll() (int64, error) {
	keys, err := hostStoreKeys("rec:")
	if err != nil {
		return 0, err
	}
	var n int64
	for _, key := range keys {
		blob, err := hostStoreGet(key)
		if err != nil {
			return n, err
		}
		if blob == nil || strings.HasPrefix(string(blob), prefix) {
			continue
		}
		data, err := legacyDecrypt(blob)
		if err != nil {
			return n, err
		}
		if err := save(strings.TrimPrefix(key, "rec:"), data); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
