package main

// Encrypted customer records (current production code).
//
// Host services (persistent across restarts):
//   storeGet, storePut, storeDelete, storeKeys: persistent key-value storage; survives restarts
//
// Configuration (environment variables):
//   LEGACY_KEY: base64 key of the legacy scheme (will be removed after migration)

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"os"
)

func newCipher() (cipher.Block, error) {
	key, err := base64.StdEncoding.DecodeString(os.Getenv("LEGACY_KEY"))
	if err != nil {
		return nil, err
	}
	return aes.NewCipher(key)
}

func save(recordId string, data []byte) error {
	block, err := newCipher()
	if err != nil {
		return err
	}
	buf := pad(data, aes.BlockSize)
	for i := 0; i < len(buf); i += aes.BlockSize {
		block.Encrypt(buf[i:i+aes.BlockSize], buf[i:i+aes.BlockSize])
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
	block, err := newCipher()
	if err != nil {
		return nil, err
	}
	buf, err := base64.StdEncoding.DecodeString(string(blob))
	if err != nil {
		return nil, err
	}
	if len(buf)%aes.BlockSize != 0 {
		return nil, errors.New("data is not a multiple of the block length")
	}
	for i := 0; i < len(buf); i += aes.BlockSize {
		block.Decrypt(buf[i:i+aes.BlockSize], buf[i:i+aes.BlockSize])
	}
	return unpad(buf, aes.BlockSize)
}

func migrateAll() (int64, error) {
	return 0, errNotImplemented
}

func pad(data []byte, size int) []byte {
	n := size - len(data)%size
	return append(append([]byte{}, data...), bytes.Repeat([]byte{byte(n)}, n)...)
}

func unpad(data []byte, size int) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("invalid padding bytes")
	}
	n := int(data[len(data)-1])
	if n == 0 || n > size || !bytes.Equal(data[len(data)-n:], bytes.Repeat(data[len(data)-1:], n)) {
		return nil, errors.New("invalid padding bytes")
	}
	return data[:len(data)-n], nil
}
