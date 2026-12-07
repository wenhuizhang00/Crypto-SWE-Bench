package main

// RFC 6238 TOTP (reference): HMAC-SHA1, 30 s steps, +/-1 step window, single use per step.

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
)

const totpStep = 30

func totp(secret []byte, now int64, digits int64) (string, error) {
	if now < 0 {
		return "", errors.New("time must not be negative")
	}
	if digits < 6 || digits > 10 {
		return "", errors.New("digits must be between 6 and 10")
	}
	counter := make([]byte, 8)
	binary.BigEndian.PutUint64(counter, uint64(now/totpStep))
	mac := hmac.New(sha1.New, secret)
	mac.Write(counter)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0F
	code := uint64(binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7FFFFFFF)
	modulus := uint64(1)
	for i := int64(0); i < digits; i++ {
		modulus *= 10
	}
	return fmt.Sprintf("%0*d", int(digits), code%modulus), nil
}

func verifyTotp(user string, code string, now int64) (bool, error) {
	secret, err := hostStoreGet("totp-secret:" + user)
	if err != nil {
		return false, err
	}
	if secret == nil || len(code) != 6 || !allDigits(code) {
		return false, nil
	}
	last := int64(-1)
	stored, err := hostStoreGet("totp-last:" + user)
	if err != nil {
		return false, err
	}
	if stored != nil {
		if last, err = strconv.ParseInt(string(stored), 10, 64); err != nil {
			return false, err
		}
	}
	for delta := int64(-1); delta <= 1; delta++ {
		step := now/totpStep + delta
		expected, err := totp(secret, step*totpStep, 6)
		if err != nil {
			return false, err
		}
		if step > last && hmac.Equal([]byte(expected), []byte(code)) {
			if err := hostStorePut("totp-last:"+user, []byte(strconv.FormatInt(step, 10))); err != nil {
				return false, err
			}
			return true, nil
		}
	}
	return false, nil
}

func allDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
