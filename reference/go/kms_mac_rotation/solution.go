package main

// Signed session tokens with rotating keys (reference solution).
//
// token = base64url(payload) "." version "." base64url(HMAC-SHA256(key[version], "tok-v1|" version "|" payload))

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

func tokenTag(version string, payload []byte) ([]byte, error) {
	key, err := hostKeysGet(version)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("tok-v1|" + version + "|"))
	mac.Write(payload)
	return mac.Sum(nil), nil
}

func sign(payload []byte) (string, error) {
	version, err := hostKeysActive()
	if err != nil {
		return "", err
	}
	tag, err := tokenTag(version, payload)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(payload) + "." + version + "." + base64.RawURLEncoding.EncodeToString(tag), nil
}

func verify(token string) ([]byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("malformed token")
	}
	provided, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("malformed token")
	}
	expected, err := tokenTag(parts[1], payload)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(expected, provided) {
		return nil, errors.New("bad signature")
	}
	return payload, nil
}
