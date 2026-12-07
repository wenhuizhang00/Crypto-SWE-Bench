package main

// HKDF-SHA256 per RFC 5869 (reference).

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
)

func hkdfSha256(ikm []byte, salt []byte, info []byte, length int64) ([]byte, error) {
	if length <= 0 || length > 255*sha256.Size {
		return nil, errors.New("invalid output length")
	}
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	extract := hmac.New(sha256.New, salt)
	extract.Write(ikm)
	prk := extract.Sum(nil)

	var okm, block []byte
	for i := 1; int64(len(okm)) < length; i++ {
		expand := hmac.New(sha256.New, prk)
		expand.Write(block)
		expand.Write(info)
		expand.Write([]byte{byte(i)})
		block = expand.Sum(nil)
		okm = append(okm, block...)
	}
	return okm[:length], nil
}
