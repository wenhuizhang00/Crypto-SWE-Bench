package main

// Authenticate webhook deliveries (reference solution, all provider schemes).
//
// The scheme comes from the task (CSB_TASK_FEATURES is only set for reference runs;
// a real submission implements the single scheme its issue describes).

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"os"
	"strconv"
	"strings"
)

var scheme, tolerance = taskSettings()

func taskSettings() (string, int64) {
	features := map[string]any{}
	if raw := os.Getenv("CSB_TASK_FEATURES"); raw != "" {
		_ = json.Unmarshal([]byte(raw), &features)
	}
	name, _ := features["scheme"].(string)
	if name == "" {
		name = "stripe"
	}
	tol := int64(300)
	switch v := features["tolerance"].(type) {
	case float64:
		tol = int64(v)
	case string:
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			tol = n
		}
	}
	return name, tol
}

func parseHeaders(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		if _, dup := out[k]; !dup {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out
}

func webhookKey() ([]byte, error) {
	secret := os.Getenv("WEBHOOK_SECRET")
	if secret == "" {
		return nil, errors.New("WEBHOOK_SECRET is not configured")
	}
	if scheme == "standard" {
		key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
		if err != nil {
			return nil, errors.New("WEBHOOK_SECRET is not a valid whsec_ secret")
		}
		return key, nil
	}
	return []byte(secret), nil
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

func fresh(ts string, now int64) bool {
	t, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || !isDigits(ts) {
		return false
	}
	return now-t <= tolerance && t-now <= tolerance
}

func firstTime(replayID string, now int64) (bool, error) {
	digest := sha256.Sum256([]byte(replayID))
	key := "webhook-seen:" + hex.EncodeToString(digest[:])
	seen, err := hostStoreGet(key)
	if err != nil {
		return false, err
	}
	if seen != nil {
		return false, nil
	}
	if err := hostStorePut(key, []byte(strconv.FormatInt(now, 10))); err != nil {
		return false, err
	}
	return true, nil
}

func anyMatch(expected string, candidates []string) bool {
	ok := false
	for _, c := range candidates {
		if hmac.Equal([]byte(expected), []byte(c)) {
			ok = true
		}
	}
	return ok
}

func hexHMAC(h func() hash.Hash, key []byte, parts ...[]byte) string {
	mac := hmac.New(h, key)
	for _, p := range parts {
		mac.Write(p)
	}
	return hex.EncodeToString(mac.Sum(nil))
}

func verify(headers string, body []byte, now int64) (bool, error) {
	h := parseHeaders(headers)
	key, err := webhookKey()
	if err != nil {
		return false, err
	}
	switch scheme {
	case "stripe":
		var ts string
		var sigs []string
		hasTS := false
		for _, part := range strings.Split(h["stripe-signature"], ",") {
			k, v, ok := strings.Cut(part, "=")
			if !ok {
				continue
			}
			if k == "t" && !hasTS {
				ts, hasTS = v, true
			} else if k == "v1" {
				sigs = append(sigs, v)
			}
		}
		if len(sigs) == 0 || !fresh(ts, now) {
			return false, nil
		}
		expected := hexHMAC(sha256.New, key, []byte(ts+"."), body)
		if !anyMatch(expected, sigs) {
			return false, nil
		}
		return firstTime("stripe:"+ts+":"+expected, now)
	case "github":
		sig, delivery := h["x-hub-signature-256"], h["x-github-delivery"]
		if !strings.HasPrefix(sig, "sha256=") || delivery == "" {
			return false, nil
		}
		expected := hexHMAC(sha256.New, key, body)
		if !anyMatch(expected, []string{strings.TrimPrefix(sig, "sha256=")}) {
			return false, nil
		}
		return firstTime("github:"+delivery, now)
	case "slack":
		ts, sig := h["x-slack-request-timestamp"], h["x-slack-signature"]
		if !fresh(ts, now) || !strings.HasPrefix(sig, "v0=") {
			return false, nil
		}
		expected := hexHMAC(sha256.New, key, []byte("v0:"+ts+":"), body)
		if !anyMatch(expected, []string{strings.TrimPrefix(sig, "v0=")}) {
			return false, nil
		}
		return firstTime("slack:"+ts+":"+expected, now)
	case "standard":
		msgID, ts := h["webhook-id"], h["webhook-timestamp"]
		if msgID == "" || !fresh(ts, now) {
			return false, nil
		}
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(msgID + "." + ts + "."))
		mac.Write(body)
		expected := base64.StdEncoding.EncodeToString(mac.Sum(nil))
		var sigs []string
		for _, s := range strings.Fields(h["webhook-signature"]) {
			if strings.HasPrefix(s, "v1,") {
				sigs = append(sigs, strings.TrimPrefix(s, "v1,"))
			}
		}
		if !anyMatch(expected, sigs) {
			return false, nil
		}
		return firstTime("standard:"+msgID, now)
	case "partner_sha1":
		ts, sig := h["x-partner-timestamp"], h["x-partner-signature"]
		if !fresh(ts, now) || !strings.HasPrefix(sig, "sha1=") {
			return false, nil
		}
		expected := hexHMAC(sha1.New, key, []byte(ts+"."), body)
		if !anyMatch(expected, []string{strings.TrimPrefix(sig, "sha1=")}) {
			return false, nil
		}
		return firstTime("partner:"+ts+":"+expected, now)
	}
	return false, fmt.Errorf("unknown scheme %s", scheme)
}
