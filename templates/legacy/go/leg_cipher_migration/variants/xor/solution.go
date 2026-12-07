package main

// Encrypted customer records (current production code).
//
// Host services (persistent across restarts):
//   storeGet, storePut, storeDelete, storeKeys: persistent key-value storage; survives restarts
//
// Configuration (environment variables):
//   LEGACY_KEY: base64 key of the legacy scheme (will be removed after migration)

import (
	"encoding/base64"
	"errors"
	"os"
)

func xor(data []byte) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(os.Getenv("LEGACY_KEY"))
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	for i, b := range data {
		out[i] = b ^ key[i%len(key)]
	}
	return out, nil
}

func save(recordId string, data []byte) error {
	buf, err := xor(data)
	if err != nil {
		return err
	}
	return hostStorePut("rec:"+recordId, []byte(base64.StdEncoding.EncodeToString(buf)))
}

func load(recordId string) ([]byte, error) {
	blob, err := hostStoreGet("rec:" + recordId)
	if err != nil {
		return nil, err
	}
	if blob == nil {
		return nil, errors.New("no such record: " + recordId)
	}
	buf, err := base64.StdEncoding.DecodeString(string(blob))
	if err != nil {
		return nil, err
	}
	return xor(buf)
}

func migrateAll() (int64, error) {
	return 0, errNotImplemented
}
