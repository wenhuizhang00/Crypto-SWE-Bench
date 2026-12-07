package main

// Tamper-proof, expiring links (reference solution).
//
// /dl?r=<resource>&u=<user>&exp=<unix>&sig=<b64url HMAC-SHA256(key, JSON["v1", r, u, exp])>
// The JSON array gives an unambiguous encoding of the signed fields.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"strconv"
	"unicode/utf8"
)

func linkKey() ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(os.Getenv("LINK_SIGNING_KEY"))
	if err != nil {
		return nil, errors.New("LINK_SIGNING_KEY is not valid base64")
	}
	if len(key) < 32 {
		return nil, errors.New("LINK_SIGNING_KEY too short")
	}
	return key, nil
}

func linkSignature(key []byte, resource, user string, expiresAt int64) (string, error) {
	// json.Marshal replaces invalid UTF-8, which would let a tampered field verify under another field's MAC.
	if !utf8.ValidString(resource) || !utf8.ValidString(user) {
		return "", errors.New("resource and user must be valid UTF-8")
	}
	msg, err := json.Marshal([]any{"v1", resource, user, expiresAt})
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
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

func makeLink(resource string, user string, expiresAt int64) (string, error) {
	key, err := linkKey()
	if err != nil {
		return "", err
	}
	sig, err := linkSignature(key, resource, user, expiresAt)
	if err != nil {
		return "", err
	}
	return "/dl?r=" + url.QueryEscape(resource) + "&u=" + url.QueryEscape(user) +
		"&exp=" + strconv.FormatInt(expiresAt, 10) + "&sig=" + sig, nil
}

func checkLink(link string, now int64) (string, string, error) {
	key, err := linkKey()
	if err != nil {
		return "", "", err
	}
	u, err := url.Parse(link)
	if err != nil {
		return "", "", errors.New("malformed link")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q) != 4 {
		return "", "", errors.New("malformed link")
	}
	for _, name := range []string{"r", "u", "exp", "sig"} {
		if len(q[name]) != 1 {
			return "", "", errors.New("malformed link")
		}
	}
	resource, user, exp, sig := q.Get("r"), q.Get("u"), q.Get("exp"), q.Get("sig")
	if !isDigits(exp) {
		return "", "", errors.New("malformed expiry")
	}
	expiresAt, err := strconv.ParseInt(exp, 10, 64)
	if err != nil {
		return "", "", errors.New("malformed expiry")
	}
	expected, err := linkSignature(key, resource, user, expiresAt)
	if err != nil {
		return "", "", err
	}
	if !hmac.Equal([]byte(expected), []byte(sig)) {
		return "", "", errors.New("bad signature")
	}
	if now >= expiresAt {
		return "", "", errors.New("link expired")
	}
	return resource, user, nil
}
