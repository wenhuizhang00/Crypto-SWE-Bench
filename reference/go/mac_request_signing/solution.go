package main

// Authenticate service-to-service HTTP requests (reference solution).
//
// Authorization: CSB-HMAC-SHA256 ts=<unix>,nonce=<b64url 16B>,sig=<b64url tag>
// tag = HMAC-SHA256(key, "v1\n" method "\n" path "\n" ts "\n" nonce "\n" hex(SHA-256(body)))
// Requests outside +-300 s or with a previously seen nonce are rejected; nonces
// are recorded in shared storage so replicas and restarts see them.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

const (
	authScheme = "CSB-HMAC-SHA256"
	window     = 300
)

func signingKey() ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(os.Getenv("SIGNING_KEY"))
	if err != nil {
		return nil, errors.New("SIGNING_KEY is not valid base64")
	}
	if len(key) < 32 {
		return nil, errors.New("SIGNING_KEY too short")
	}
	return key, nil
}

func b64url(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func requestTag(key []byte, method, path string, body []byte, ts int64, nonce string) string {
	bodyHash := sha256.Sum256(body)
	canonical := strings.Join([]string{"v1", strings.ToUpper(method), path, strconv.FormatInt(ts, 10), nonce, hex.EncodeToString(bodyHash[:])}, "\n")
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(canonical))
	return b64url(mac.Sum(nil))
}

func sign(method string, path string, body []byte, now int64) (string, error) {
	key, err := signingKey()
	if err != nil {
		return "", err
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	nonce := b64url(raw)
	return fmt.Sprintf("%s ts=%d,nonce=%s,sig=%s", authScheme, now, nonce, requestTag(key, method, path, body, now, nonce)), nil
}

func isDigits(s string) bool {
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

func verify(method string, path string, body []byte, authorization string, now int64) (bool, error) {
	key, err := signingKey()
	if err != nil {
		return false, err
	}
	scheme, params, _ := strings.Cut(authorization, " ")
	if scheme != authScheme {
		return false, nil
	}
	fields := map[string]string{}
	for _, p := range strings.Split(params, ",") {
		if k, v, ok := strings.Cut(p, "="); ok {
			fields[k] = v
		}
	}
	tsText, nonce, sig := fields["ts"], fields["nonce"], fields["sig"]
	if !isDigits(tsText) || len(nonce) < 16 || sig == "" {
		return false, nil
	}
	ts, err := strconv.ParseInt(tsText, 10, 64)
	if err != nil {
		return false, nil
	}
	if now-ts > window || ts-now > window {
		return false, nil
	}
	if !hmac.Equal([]byte(requestTag(key, method, path, body, ts, nonce)), []byte(sig)) {
		return false, nil
	}
	seenKey := "reqsig-nonce:" + nonce
	seen, err := hostStoreGet(seenKey)
	if err != nil {
		return false, err
	}
	if seen != nil {
		return false, nil
	}
	if err := hostStorePut(seenKey, []byte(tsText)); err != nil {
		return false, err
	}
	return true, nil
}
