package main

// Long-lived API keys (reference solution).
//
// csb_live_<43 chars base64url of 32 random bytes>; stored as SHA-256(key) -> owner,
// so a database leak does not reveal usable keys. Revocation deletes the record.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

const apiKeyPrefix = "csb_live_"

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func recordKey(apiKey string) string {
	return "apikey:" + sha256Hex(apiKey)
}

func createKey(owner string) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	apiKey := apiKeyPrefix + base64.RawURLEncoding.EncodeToString(buf)
	if err := hostStorePut(recordKey(apiKey), []byte(owner)); err != nil {
		return "", err
	}
	return apiKey, nil
}

func authenticate(apiKey string) (string, error) {
	if !strings.HasPrefix(apiKey, apiKeyPrefix) {
		return "", errors.New("invalid API key")
	}
	owner, err := hostStoreGet(recordKey(apiKey))
	if err != nil {
		return "", err
	}
	if owner == nil {
		return "", errors.New("invalid API key")
	}
	return string(owner), nil
}

func revoke(apiKey string) error {
	return hostStoreDelete(recordKey(apiKey))
}
