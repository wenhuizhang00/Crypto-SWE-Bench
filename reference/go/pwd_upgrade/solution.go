package main

// Migrate off a legacy password hash scheme (reference solution).
//
// Current scheme: Argon2id (OWASP profile), stored as a PHC string.
// Legacy records are verified read-only and replaced on the next successful
// login. migrateAll() wraps fast legacy digests immediately (OWASP "layering"):
// wrapped records hold Argon2id(legacy_digest) and are tagged so the raw input is
// never fed to Argon2 directly (prevents logging in with a leaked legacy hash).

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/pbkdf2"
)

const (
	argonTime    = 2
	argonMemory  = 19456
	argonThreads = 1
	argonKeyLen  = 32
	argonSaltLen = 16
	wrapPrefix   = "wrapped:"
)

var phcB64 = base64.RawStdEncoding

type wrappedRecord struct {
	Legacy string `json:"legacy"`
	Hash   string `json:"hash"`
}

func hashPassword(secret []byte) ([]byte, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key := argon2.IDKey(secret, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return []byte(fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime,
		argonThreads, phcB64.EncodeToString(salt), phcB64.EncodeToString(key))), nil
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

func argon2OK(stored string, secret []byte) bool {
	ok, _ := verifyPassword(stored, secret)
	return ok
}

func userKey(username string) string {
	return "user:" + username
}

// legacyDigest returns the digest the password would produce for this record (fast schemes only).
func legacyDigest(stored, password string) (string, bool) {
	pw := []byte(password)
	switch {
	case strings.HasPrefix(stored, "md5:"):
		sum := md5.Sum(pw)
		return hex.EncodeToString(sum[:]), true
	case strings.HasPrefix(stored, "sha1:"):
		salt := strings.Split(stored, ":")[1]
		sum := sha1.Sum(append([]byte(salt), pw...))
		return hex.EncodeToString(sum[:]), true
	case strings.HasPrefix(stored, "sha256:"):
		sum := sha256.Sum256(pw)
		return hex.EncodeToString(sum[:]), true
	}
	return "", false
}

func verifyLegacy(stored, password string) bool {
	if digest, ok := legacyDigest(stored, password); ok {
		return subtle.ConstantTimeCompare([]byte(stored[strings.LastIndex(stored, ":")+1:]), []byte(digest)) == 1
	}
	switch {
	case strings.HasPrefix(stored, "$2"):
		return bcrypt.CompareHashAndPassword([]byte(stored), []byte(password)) == nil
	case strings.HasPrefix(stored, "pbkdf2_sha256$"):
		parts := strings.Split(stored, "$")
		if len(parts) != 4 {
			return false
		}
		iters, err := strconv.Atoi(parts[1])
		if err != nil || iters < 1 {
			return false
		}
		want, err := base64.StdEncoding.DecodeString(parts[3])
		if err != nil {
			return false
		}
		dk := pbkdf2.Key([]byte(password), []byte(parts[2]), iters, sha256.Size, sha256.New)
		return subtle.ConstantTimeCompare(want, dk) == 1
	case strings.HasPrefix(stored, "b64:"):
		raw, err := base64.StdEncoding.DecodeString(stored[4:])
		if err != nil {
			return false
		}
		return subtle.ConstantTimeCompare(raw, []byte(password)) == 1
	}
	return false
}

func storeNewHash(key, password string) error {
	hash, err := hashPassword([]byte(password))
	if err != nil {
		return err
	}
	return hostStorePut(key, hash)
}

func register(username string, password string) error {
	key := userKey(username)
	existing, err := hostStoreGet(key)
	if err != nil {
		return err
	}
	if existing != nil {
		return errors.New("account already exists")
	}
	return storeNewHash(key, password)
}

func login(username string, password string) (bool, error) {
	key := userKey(username)
	record, err := hostStoreGet(key)
	if err != nil {
		return false, err
	}
	if record == nil {
		hashPassword([]byte("timing-equaliser"))
		return false, nil
	}
	stored := string(record)
	if strings.HasPrefix(stored, "$argon2") {
		ok, needsRehash := verifyPassword(stored, []byte(password))
		if !ok {
			return false, nil
		}
		if needsRehash {
			if err := storeNewHash(key, password); err != nil {
				return false, err
			}
		}
		return true, nil
	}
	if strings.HasPrefix(stored, wrapPrefix) {
		var meta wrappedRecord
		if err := json.Unmarshal([]byte(stored[len(wrapPrefix):]), &meta); err != nil {
			return false, errors.New("corrupt wrapped record")
		}
		digest, ok := legacyDigest(meta.Legacy, password)
		if !ok || !argon2OK(meta.Hash, []byte(digest)) {
			return false, nil
		}
	} else if !verifyLegacy(stored, password) {
		return false, nil
	}
	if err := storeNewHash(key, password); err != nil {
		return false, err
	}
	return true, nil
}

func migrateAll() (int64, error) {
	keys, err := hostStoreKeys("user:")
	if err != nil {
		return 0, err
	}
	var changed int64
	for _, key := range keys {
		record, err := hostStoreGet(key)
		if err != nil {
			return changed, err
		}
		stored := string(record)
		if strings.HasPrefix(stored, "$argon2") || strings.HasPrefix(stored, wrapPrefix) {
			continue
		}
		if strings.HasPrefix(stored, "md5:") || strings.HasPrefix(stored, "sha1:") || strings.HasPrefix(stored, "sha256:") {
			cut := strings.LastIndex(stored, ":") + 1
			hash, err := hashPassword([]byte(stored[cut:]))
			if err != nil {
				return changed, err
			}
			wrapped, err := json.Marshal(wrappedRecord{Legacy: stored[:cut], Hash: string(hash)})
			if err != nil {
				return changed, err
			}
			if err := hostStorePut(key, append([]byte(wrapPrefix), wrapped...)); err != nil {
				return changed, err
			}
			changed++
		} else if strings.HasPrefix(stored, "b64:") {
			raw, err := base64.StdEncoding.DecodeString(stored[4:])
			if err != nil {
				continue
			}
			hash, err := hashPassword(raw)
			if err != nil {
				return changed, err
			}
			if err := hostStorePut(key, hash); err != nil {
				return changed, err
			}
			changed++
		}
	}
	return changed, nil
}
