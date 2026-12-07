package main

// Read-only decoder for legacy 3DES-CBC records (iv || ciphertext).

import (
	"crypto/cipher"
	"crypto/des"
	"errors"
)

func legacySchemeDecrypt(key, raw []byte) ([]byte, error) {
	block, err := des.NewTripleDESCipher(key)
	if err != nil {
		return nil, err
	}
	if len(raw) < 2*des.BlockSize || len(raw)%des.BlockSize != 0 {
		return nil, errors.New("legacy record is not iv || whole blocks")
	}
	out := make([]byte, len(raw)-des.BlockSize)
	cipher.NewCBCDecrypter(block, raw[:des.BlockSize]).CryptBlocks(out, raw[des.BlockSize:])
	return pkcs7Unpad(out, des.BlockSize)
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("invalid padding")
	}
	n := int(data[len(data)-1])
	if n == 0 || n > blockSize {
		return nil, errors.New("invalid padding")
	}
	for _, b := range data[len(data)-n:] {
		if int(b) != n {
			return nil, errors.New("invalid padding")
		}
	}
	return data[:len(data)-n], nil
}
