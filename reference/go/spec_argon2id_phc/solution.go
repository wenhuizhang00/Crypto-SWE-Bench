package main

// Argon2id PHC hashes with the OWASP profile (reference).

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	timeCost    = 2
	memoryCost  = 19456
	parallelism = 1
	hashLen     = 32
	saltLen     = 16
	// Upper bound on m for stored hashes, so a crafted PHC string cannot exhaust memory.
	maxMemoryKiB = 1 << 20
)

var b64 = base64.RawStdEncoding

func hashPassword(password string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	tag := argon2.IDKey([]byte(password), salt, timeCost, memoryCost, parallelism, hashLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, memoryCost, timeCost, parallelism,
		b64.EncodeToString(salt), b64.EncodeToString(tag)), nil
}

func verifyPassword(password string, phc string) (bool, error) {
	fields := strings.Split(phc, "$")
	if len(fields) != 6 || fields[0] != "" || fields[1] != "argon2id" || fields[2] != "v=19" {
		return false, nil
	}
	m, t, p, ok := parseParams(fields[3])
	if !ok {
		return false, nil
	}
	salt, err := b64.DecodeString(fields[4])
	if err != nil || len(salt) < 8 {
		return false, nil
	}
	want, err := b64.DecodeString(fields[5])
	if err != nil || len(want) < 4 {
		return false, nil
	}
	got := argon2.IDKey([]byte(password), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// parseParams reads "m=<KiB>,t=<passes>,p=<lanes>" and enforces the RFC 9106 minimums.
func parseParams(s string) (uint32, uint32, uint8, bool) {
	parts := strings.Split(s, ",")
	if len(parts) != 3 || !strings.HasPrefix(parts[0], "m=") || !strings.HasPrefix(parts[1], "t=") ||
		!strings.HasPrefix(parts[2], "p=") {
		return 0, 0, 0, false
	}
	m, errM := strconv.ParseUint(parts[0][2:], 10, 32)
	t, errT := strconv.ParseUint(parts[1][2:], 10, 32)
	p, errP := strconv.ParseUint(parts[2][2:], 10, 8)
	if errM != nil || errT != nil || errP != nil || t < 1 || p < 1 || m < 8*p || m > maxMemoryKiB {
		return 0, 0, 0, false
	}
	return uint32(m), uint32(t), uint8(p), true
}
