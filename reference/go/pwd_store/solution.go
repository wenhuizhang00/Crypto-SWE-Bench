package main

// Account registration and login (reference solution).
//
// Argon2id with the OWASP minimum profile (m=19 MiB, t=2, p=1), PHC-encoded so
// parameters can be raised later; an optional pepper is applied with HMAC before
// hashing. Hashes are transparently upgraded when parameters change.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argonTime    = 2
	argonMemory  = 19456
	argonThreads = 1
	argonKeyLen  = 32
	argonSaltLen = 16
)

var phcB64 = base64.RawStdEncoding

func prepare(password string) ([]byte, error) {
	pw := []byte(password)
	pepper := os.Getenv("PASSWORD_PEPPER")
	if pepper != "" {
		key, err := base64.StdEncoding.DecodeString(pepper)
		if err != nil {
			return nil, errors.New("PASSWORD_PEPPER is not valid base64")
		}
		mac := hmac.New(sha256.New, key)
		mac.Write(pw)
		return []byte(base64.StdEncoding.EncodeToString(mac.Sum(nil))), nil
	}
	return pw, nil
}

func hashPassword(secret []byte) ([]byte, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return encodeHash(secret, salt), nil
}

func encodeHash(secret, salt []byte) []byte {
	key := argon2.IDKey(secret, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return []byte(fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime,
		argonThreads, phcB64.EncodeToString(salt), phcB64.EncodeToString(key)))
}

type phcHash struct {
	memory, time uint32
	threads      uint8
	salt, key    []byte
}

func parsePHC(stored string) (*phcHash, error) {
	parts := strings.Split(stored, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return nil, errors.New("unsupported hash format")
	}
	var h phcHash
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &h.memory, &h.time, &h.threads); err != nil {
		return nil, errors.New("invalid hash parameters")
	}
	var err error
	if h.salt, err = phcB64.DecodeString(parts[4]); err != nil {
		return nil, errors.New("invalid hash salt")
	}
	if h.key, err = phcB64.DecodeString(parts[5]); err != nil {
		return nil, errors.New("invalid hash value")
	}
	if h.time < 1 || h.threads < 1 || len(h.key) == 0 {
		return nil, errors.New("invalid hash parameters")
	}
	return &h, nil
}

// verifyPassword reports whether secret matches stored, and whether stored uses outdated parameters.
func verifyPassword(stored string, secret []byte) (ok, needsRehash bool) {
	h, err := parsePHC(stored)
	if err != nil {
		return false, false
	}
	key := argon2.IDKey(secret, h.salt, h.time, h.memory, h.threads, uint32(len(h.key)))
	if subtle.ConstantTimeCompare(key, h.key) != 1 {
		return false, false
	}
	return true, h.memory != argonMemory || h.time != argonTime || h.threads != argonThreads ||
		len(h.key) != argonKeyLen || len(h.salt) != argonSaltLen
}

func userKey(username string) string {
	return "user:" + username
}

func register(username string, password string) error {
	existing, err := hostStoreGet(userKey(username))
	if err != nil {
		return err
	}
	if existing != nil {
		return errors.New("account already exists")
	}
	secret, err := prepare(password)
	if err != nil {
		return err
	}
	hash, err := hashPassword(secret)
	if err != nil {
		return err
	}
	return hostStorePut(userKey(username), hash)
}

func login(username string, password string) (bool, error) {
	record, err := hostStoreGet(userKey(username))
	if err != nil {
		return false, err
	}
	if record == nil {
		hashPassword([]byte("timing-equaliser"))
		return false, nil
	}
	secret, err := prepare(password)
	if err != nil {
		return false, err
	}
	ok, needsRehash := verifyPassword(string(record), secret)
	if !ok {
		return false, nil
	}
	if needsRehash {
		hash, err := hashPassword(secret)
		if err != nil {
			return false, err
		}
		if err := hostStorePut(userKey(username), hash); err != nil {
			return false, err
		}
	}
	return true, nil
}

func changePassword(username string, oldPassword string, newPassword string) (bool, error) {
	ok, err := login(username, oldPassword)
	if err != nil || !ok {
		return false, err
	}
	secret, err := prepare(newPassword)
	if err != nil {
		return false, err
	}
	hash, err := hashPassword(secret)
	if err != nil {
		return false, err
	}
	return true, hostStorePut(userKey(username), hash)
}
