package main

// Django-compatible PBKDF2-SHA256 hashes (reference).

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"golang.org/x/crypto/pbkdf2"
)

const (
	algorithm  = "pbkdf2_sha256"
	iterations = 600000
	saltLength = 22
	saltChars  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

func encode(password string, salt string, iter int) string {
	dk := pbkdf2.Key([]byte(password), []byte(salt), iter, sha256.Size, sha256.New)
	return fmt.Sprintf("%s$%d$%s$%s", algorithm, iter, salt, base64.StdEncoding.EncodeToString(dk))
}

func makePassword(password string) (string, error) {
	salt := make([]byte, saltLength)
	for i := range salt {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(saltChars))))
		if err != nil {
			return "", err
		}
		salt[i] = saltChars[n.Int64()]
	}
	return encode(password, string(salt), iterations), nil
}

func checkPassword(password string, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != algorithm || parts[2] == "" || !allDigits(parts[1]) {
		return false, nil
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1 {
		return false, nil
	}
	return hmac.Equal([]byte(encode(password, parts[2], iter)), []byte(encoded)), nil
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
