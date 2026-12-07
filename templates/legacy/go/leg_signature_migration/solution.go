package main

// Firmware update signatures (current production code, RSA-1024 / SHA-1).
//
// Configuration (environment variables):
//   LEGACY_PUBLIC_KEY: PEM RSA-1024 public key of the old scheme

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strconv"
)

func signUpdate(data []byte, timestamp int64) ([]byte, error) {
	return nil, fmt.Errorf("%w: the old signing key was retired; implement signing with NEW_SIGNING_KEY", errNotImplemented)
}

func verifyUpdate(data []byte, signature []byte, timestamp int64) (bool, error) {
	block, _ := pem.Decode([]byte(os.Getenv("LEGACY_PUBLIC_KEY")))
	if block == nil {
		return false, errors.New("LEGACY_PUBLIC_KEY is not a PEM public key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return false, err
	}
	pub, ok := key.(*rsa.PublicKey)
	if !ok {
		return false, nil
	}
	digest := sha1.Sum(append([]byte(strconv.FormatInt(timestamp, 10)+"\n"), data...))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA1, digest[:], signature) == nil, nil
}
