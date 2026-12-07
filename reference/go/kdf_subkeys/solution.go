package main

// Purpose-separated subkeys (reference solution): HKDF-SHA256 with an unambiguous,
// length-prefixed info string, so (purpose, context) pairs can never collide.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"os"

	"golang.org/x/crypto/hkdf"
)

func lengthPrefixed(s string) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(s))), s...)
}

func hkdfSHA256(secret, info []byte, length int) ([]byte, error) {
	key := make([]byte, length)
	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, nil, info), key); err != nil {
		return nil, err
	}
	return key, nil
}

func derive(purpose string, context string, length int64) ([]byte, error) {
	master, err := base64.StdEncoding.DecodeString(os.Getenv("MASTER_KEY"))
	if err != nil {
		return nil, errors.New("MASTER_KEY is not valid base64")
	}
	if len(master) < 32 {
		return nil, errors.New("MASTER_KEY too short")
	}
	if length < 16 || length > 255*32 {
		return nil, errors.New("unsupported key length")
	}
	info := append([]byte("csb-key-hierarchy-v1"), lengthPrefixed(purpose)...)
	info = append(info, lengthPrefixed(context)...)
	return hkdfSHA256(master, info, int(length))
}
