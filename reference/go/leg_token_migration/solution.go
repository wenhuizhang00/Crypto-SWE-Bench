package main

// Password-reset tokens migrated off md5(username + time) (reference solution).
//
// New tokens: 256-bit CSPRNG, stored as SHA-256(token). Links already e-mailed with
// legacy tokens (stored in plaintext as reset:<md5 hex>) keep working until they
// expire and are consumed on use; no new legacy tokens are ever issued.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"regexp"
)

var legacyToken = regexp.MustCompile(`^[0-9a-f]{32}$`)

var tokenTTL = loadTTL()

type resetRecord struct {
	User string `json:"user"`
	Exp  int64  `json:"exp"`
}

func loadTTL() int64 {
	var features struct {
		TTL *int64 `json:"ttl"`
	}
	if json.Unmarshal([]byte(os.Getenv("CSB_TASK_FEATURES")), &features) == nil && features.TTL != nil {
		return *features.TTL
	}
	return 1800
}

func storeKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return "reset:" + hex.EncodeToString(sum[:])
}

func issueToken(username string, now int64) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	record, err := json.Marshal(resetRecord{User: username, Exp: now + tokenTTL})
	if err != nil {
		return "", err
	}
	if err := hostStorePut(storeKey(token), record); err != nil {
		return "", err
	}
	return token, nil
}

func redeemToken(token string, now int64) (string, error) {
	key := storeKey(token)
	raw, err := hostStoreGet(key)
	if err != nil {
		return "", err
	}
	if raw == nil && legacyToken.MatchString(token) {
		key = "reset:" + token
		if raw, err = hostStoreGet(key); err != nil {
			return "", err
		}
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
