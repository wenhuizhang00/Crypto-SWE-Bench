package main

// Session cookies without a padding oracle (reference solution).
//
// New cookies: "v2." + base64url(nonce || AES-256-GCM(json, aad="session-v2")) under COOKIE_AUTH_KEY.
// Legacy AES-CBC cookies are still decrypted during the migration window, but
// every failure (bad base64, bad padding, bad JSON, wrong shape) yields the same
// 401, so the response no longer reveals padding validity.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
)

var aad = []byte("session-v2")

func b64e(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func b64d(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

func authAEAD() (cipher.AEAD, error) {
	key, err := base64.StdEncoding.DecodeString(os.Getenv("COOKIE_AUTH_KEY"))
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func issue(user string) (string, error) {
	payload, err := json.Marshal(map[string]string{"u": user})
	if err != nil {
		return "", err
	}
	aead, err := authAEAD()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return "v2." + b64e(aead.Seal(nonce, nonce, payload, aad)), nil
}

func pkcs7Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return nil, errors.New("invalid padding")
	}
	n := data[len(data)-1]
	good := subtle.ConstantTimeLessOrEq(1, int(n)) & subtle.ConstantTimeLessOrEq(int(n), aes.BlockSize)
	for i := 1; i <= aes.BlockSize; i++ {
		inPad := subtle.ConstantTimeLessOrEq(i, int(n))
		good &= subtle.ConstantTimeByteEq(data[len(data)-i], n) | (inPad ^ 1)
	}
	if good != 1 {
		return nil, errors.New("invalid padding")
	}
	return data[:len(data)-int(n)], nil
}

func session(cookie string) (map[string]any, error) {
	var payload []byte
	if strings.HasPrefix(cookie, "v2.") {
		raw, err := b64d(cookie[3:])
		if err != nil {
			return nil, err
		}
		aead, err := authAEAD()
		if err != nil {
			return nil, err
		}
		if len(raw) < 12 {
			return nil, errors.New("cookie too short")
		}
		if payload, err = aead.Open(nil, raw[:12], raw[12:], aad); err != nil {
			return nil, err
		}
	} else {
		raw, err := base64.StdEncoding.DecodeString(cookie)
		if err != nil {
			return nil, err
		}
		key, err := base64.StdEncoding.DecodeString(os.Getenv("COOKIE_KEY"))
		if err != nil {
			return nil, err
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		if len(raw) < 2*aes.BlockSize || len(raw)%aes.BlockSize != 0 {
			return nil, errors.New("malformed legacy cookie")
		}
		padded := make([]byte, len(raw)-aes.BlockSize)
		cipher.NewCBCDecrypter(block, raw[:aes.BlockSize]).CryptBlocks(padded, raw[aes.BlockSize:])
		if payload, err = pkcs7Unpad(padded); err != nil {
			return nil, err
		}
	}
	var s map[string]any
	if err := json.Unmarshal(payload, &s); err != nil {
		return nil, err
	}
	return s, nil
}

func handle(cookie string) (int64, error) {
	s, err := session(cookie)
	if err == nil {
		if _, ok := s["u"].(string); ok {
			return 200, nil
		}
	}
	return 401, nil
}
