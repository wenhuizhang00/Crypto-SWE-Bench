package main

// Password-reset tokens (current production code).
//
// Host services (persistent across restarts):
//   storeGet, storePut, storeDelete, storeKeys: persistent key-value storage; survives restarts

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
)

const ttl = 1800

func issueToken(username string, now int64) (string, error) {
	sum := md5.Sum([]byte(fmt.Sprintf("%s%d", username, now)))
	token := hex.EncodeToString(sum[:])
	record := fmt.Sprintf(`{"user": %s, "exp": %d}`, jsonString(username), now+ttl)
	if err := hostStorePut("reset:"+token, []byte(record)); err != nil {
		return "", err
	}
	return token, nil
}

func redeemToken(token string, now int64) (string, error) {
	raw, err := hostStoreGet("reset:" + token)
	if err != nil {
		return "", err
	}
	if raw == nil {
		return "", errors.New("invalid token")
	}
	var record map[string]any
	if err := json.Unmarshal(raw, &record); err != nil {
		return "", err
	}
	user, ok := record["user"].(string)
	if !ok {
		return "", errors.New("malformed reset record")
	}
	return user, nil
}

var jsonEscapes = map[uint16]string{'"': `\"`, '\\': `\\`, '\b': `\b`, '\f': `\f`, '\n': `\n`, '\r': `\r`, '\t': `\t`}

// jsonString quotes s as an ASCII-only JSON string (everything outside printable ASCII as \uXXXX).
func jsonString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, c := range utf16.Encode([]rune(s)) {
		if e, ok := jsonEscapes[c]; ok {
			b.WriteString(e)
		} else if c >= 0x20 && c < 0x7f {
			b.WriteByte(byte(c))
		} else {
			fmt.Fprintf(&b, `\u%04x`, c)
		}
	}
	b.WriteByte('"')
	return b.String()
}
