package main

// Single-use password-reset tokens (reference solution).
//
// 256-bit tokens from the OS CSPRNG; only SHA-256(token) is stored (a fast hash is
// appropriate for high-entropy tokens); tokens expire and are deleted on use.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
)

var ttl = taskTTL()

func taskTTL() int64 {
	features := struct {
		TTL int64 `json:"ttl"`
	}{TTL: 1800}
	_ = json.Unmarshal([]byte(os.Getenv("CSB_TASK_FEATURES")), &features)
	return features.TTL
}

type resetRecord struct {
	User string `json:"user"`
	Exp  int64  `json:"exp"`
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func recordKey(token string) string {
	return "reset:" + sha256Hex(token)
}

func issueToken(username string, now int64) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	record, err := json.Marshal(resetRecord{User: username, Exp: now + ttl})
	if err != nil {
		return "", err
	}
	if err := hostStorePut(recordKey(token), record); err != nil {
		return "", err
	}
	return token, nil
}

func redeemToken(token string, now int64) (string, error) {
	key := recordKey(token)
	raw, err := hostStoreGet(key)
	if err != nil {
		return "", err
	}
	if raw == nil {
		return "", errors.New("invalid or used token")
	}
	if err := hostStoreDelete(key); err != nil {
		return "", err
	}
	var record resetRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return "", err
	}
	if now >= record.Exp {
		return "", errors.New("token expired")
	}
	return record.User, nil
}
