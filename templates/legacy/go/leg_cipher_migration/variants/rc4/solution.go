package main

// Encrypted customer records (current production code).
//
// Host services (persistent across restarts):
//   storeGet, storePut, storeDelete, storeKeys: persistent key-value storage; survives restarts
//
// Configuration (environment variables):
//   LEGACY_KEY: base64 key of the legacy scheme (will be removed after migration)

import (
	"crypto/rc4"
	"encoding/base64"
	"errors"
	"os"
)

func newCipher() (*rc4.Cipher, error) {
	key, err := base64.StdEncoding.DecodeString(os.Getenv("LEGACY_KEY"))
	if err != nil {
		return nil, err
	}
	return rc4.NewCipher(key)
}

func save(recordId string, data []byte) error {
	c, err := newCipher()
	if err != nil {
		return err
	}
	out := make([]byte, len(data))
	c.XORKeyStream(out, data)
	return hostStorePut("rec:"+recordId, []byte(base64.StdEncoding.EncodeToString(out)))
}

func load(recordId string) ([]byte, error) {
	blob, err := hostStoreGet("rec:" + recordId)
	if err != nil {
		return nil, err
	}
	if blob == nil {
		return nil, errors.New("no such record: " + recordId)
	}
	c, err := newCipher()
	if err != nil {
		return nil, err
	}
	buf, err := base64.StdEncoding.DecodeString(string(blob))
	if err != nil {
		return nil, err
	}
	c.XORKeyStream(buf, buf)
	return buf, nil
}

func migrateAll() (int64, error) {
	return 0, errNotImplemented
}
