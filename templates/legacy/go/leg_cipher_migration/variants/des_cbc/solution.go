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
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
)

func newCipher() (cipher.Block, error) {
	key, err := base64.StdEncoding.DecodeString(os.Getenv("LEGACY_KEY"))
	if err != nil {
		return nil, err
	}
	return des.NewTripleDESCipher(key)
}

func save(recordId string, data []byte) error {
	block, err := newCipher()
	if err != nil {
		return err
	}
	padded := pad(data, des.BlockSize)
	out := make([]byte, des.BlockSize+len(padded))
	if _, err := rand.Read(out[:des.BlockSize]); err != nil {
		return err
	}
	cipher.NewCBCEncrypter(block, out[:des.BlockSize]).CryptBlocks(out[des.BlockSize:], padded)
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
	block, err := newCipher()
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(string(blob))
	if err != nil {
		return nil, err
	}
	if len(raw) < des.BlockSize {
		return nil, errors.New("invalid IV size")
	}
	buf := raw[des.BlockSize:]
	if len(buf)%des.BlockSize != 0 {
		return nil, errors.New("data is not a multiple of the block length")
	}
	cipher.NewCBCDecrypter(block, raw[:des.BlockSize]).CryptBlocks(buf, buf)
	return unpad(buf, des.BlockSize)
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
