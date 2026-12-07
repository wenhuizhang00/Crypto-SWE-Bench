package main

// Numeric verification codes (reference solution).
//
// Uniform codes via crypto/rand.Int (no modulo bias); one active code per user,
// stored as a hash with expiry and an attempt counter (5 tries).

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
)

var (
	digits      = feature("digits", 6)
	ttl         = int64(feature("ttl", 300))
	maxAttempts = feature("max_attempts", 5)
)

func feature(name string, fallback int) int {
	var features map[string]any
	if json.Unmarshal([]byte(os.Getenv("CSB_TASK_FEATURES")), &features) == nil {
		if v, ok := features[name].(float64); ok {
			return int(v)
		}
	}
	return fallback
}

type codeRecord struct {
	H     string `json:"h"`
	Exp   int64  `json:"exp"`
	Tries int    `json:"tries"`
}

func newCode() (string, error) {
	limit := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(digits)), nil)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%0*d", digits, n.Int64()), nil
}

func codeDigest(user, code string) string {
	sum := sha256.Sum256([]byte(user + "\x00" + code))
	return hex.EncodeToString(sum[:])
}

func generateCodes(count int64) ([]string, error) {
	codes := make([]string, 0, count)
	for i := int64(0); i < count; i++ {
		code, err := newCode()
		if err != nil {
			return nil, err
		}
		codes = append(codes, code)
	}
	return codes, nil
}

func issueCode(user string, now int64) (string, error) {
	code, err := newCode()
	if err != nil {
		return "", err
	}
	record, err := json.Marshal(codeRecord{H: codeDigest(user, code), Exp: now + ttl})
	if err != nil {
		return "", err
	}
	if err := hostStorePut("otp:"+user, record); err != nil {
		return "", err
	}
	return code, nil
}

func verifyCode(user string, code string, now int64) (bool, error) {
	raw, err := hostStoreGet("otp:" + user)
	if err != nil {
		return false, err
	}
	if raw == nil {
		return false, nil
	}
	var rec codeRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return false, err
	}
	if now >= rec.Exp || rec.Tries >= maxAttempts {
		return false, hostStoreDelete("otp:" + user)
	}
	if subtle.ConstantTimeCompare([]byte(rec.H), []byte(codeDigest(user, code))) == 1 {
		if err := hostStoreDelete("otp:" + user); err != nil {
			return false, err
		}
		return true, nil
	}
	rec.Tries++
	updated, err := json.Marshal(rec)
	if err != nil {
		return false, err
	}
	return false, hostStorePut("otp:"+user, updated)
}
