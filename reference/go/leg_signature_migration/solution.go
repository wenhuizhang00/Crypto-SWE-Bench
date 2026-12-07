package main

// Firmware update signatures migrated to Ed25519 (reference solution).
//
// New: signature = "v2" || Ed25519(new key, "update-v2\n" || timestamp || "\n" || data)
// Legacy RSA-1024/SHA-1 signatures over "<timestamp>\n" || data are accepted only
// for releases before LEGACY_CUTOFF; the timestamp is covered by both signatures.

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"strconv"
)

var tag = []byte("v2")

func message(data []byte, timestamp int64) []byte {
	return append([]byte("update-v2\n"+strconv.FormatInt(timestamp, 10)+"\n"), data...)
}

func pemBytes(envVar string) ([]byte, error) {
	block, _ := pem.Decode([]byte(os.Getenv(envVar)))
	if block == nil {
		return nil, errors.New(envVar + " does not hold a PEM block")
	}
	return block.Bytes, nil
}

func publicKey(envVar string) (crypto.PublicKey, error) {
	der, err := pemBytes(envVar)
	if err != nil {
		return nil, err
	}
	return x509.ParsePKIXPublicKey(der)
}

func signUpdate(data []byte, timestamp int64) ([]byte, error) {
	der, err := pemBytes("NEW_SIGNING_KEY")
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("NEW_SIGNING_KEY must be Ed25519")
	}
	return append(append([]byte{}, tag...), ed25519.Sign(priv, message(data, timestamp))...), nil
}

func verifyUpdate(data []byte, signature []byte, timestamp int64) (bool, error) {
	if bytes.HasPrefix(signature, tag) && len(signature) == len(tag)+ed25519.SignatureSize {
		key, err := publicKey("NEW_PUBLIC_KEY")
		if err != nil {
			return false, nil
		}
		pub, ok := key.(ed25519.PublicKey)
		if !ok {
			return false, nil
		}
		return ed25519.Verify(pub, message(data, timestamp), signature[len(tag):]), nil
	}
	cutoff, err := strconv.ParseInt(os.Getenv("LEGACY_CUTOFF"), 10, 64)
	if err != nil || timestamp >= cutoff {
		return false, nil
	}
	key, err := publicKey("LEGACY_PUBLIC_KEY")
	if err != nil {
		return false, nil
	}
	pub, ok := key.(*rsa.PublicKey)
	if !ok {
		return false, nil
	}
	digest := sha1.Sum(append([]byte(strconv.FormatInt(timestamp, 10)+"\n"), data...))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA1, digest[:], signature) == nil, nil
}
