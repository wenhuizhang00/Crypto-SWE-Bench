package main

// Session cookies (current production code).
//
// Configuration (environment variables):
//   COOKIE_KEY: base64 16-byte AES key of the existing (legacy) cookies

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode/utf16"
)

func newCipher() (cipher.Block, error) {
	key, err := base64.StdEncoding.DecodeString(os.Getenv("COOKIE_KEY"))
	if err != nil {
		return nil, err
	}
	return aes.NewCipher(key)
}

func issue(user string) (string, error) {
	block, err := newCipher()
	if err != nil {
		return "", err
	}
	padded := pad([]byte(`{"u": `+jsonString(user)+`}`), aes.BlockSize)
	out := make([]byte, aes.BlockSize+len(padded))
	if _, err := rand.Read(out[:aes.BlockSize]); err != nil {
		return "", err
	}
	cipher.NewCBCEncrypter(block, out[:aes.BlockSize]).CryptBlocks(out[aes.BlockSize:], padded)
	return base64.StdEncoding.EncodeToString(out), nil
}

func handle(cookie string) (int64, error) {
	raw, err := base64.StdEncoding.DecodeString(cookie)
	if err != nil {
		return 0, err
	}
	block, err := newCipher()
	if err != nil {
		return 0, err
	}
	if len(raw) < aes.BlockSize {
		return 0, errors.New("invalid IV size")
	}
	data := raw[aes.BlockSize:]
	if len(data)%aes.BlockSize != 0 {
		return 403, nil // bad padding
	}
	cipher.NewCBCDecrypter(block, raw[:aes.BlockSize]).CryptBlocks(data, data)
	if data, err = unpad(data, aes.BlockSize); err != nil {
		return 403, nil // bad padding
	}
	var session map[string]any
	if err := json.Unmarshal(data, &session); err != nil {
		return 400, nil // malformed session
	}
	if _, ok := session["u"]; !ok {
		return 400, nil // malformed session
	}
	return 200, nil
}

func pad(data []byte, size int) []byte {
	n := size - len(data)%size
	return append(append([]byte{}, data...), bytes.Repeat([]byte{byte(n)}, n)...)
}

func unpad(data []byte, size int) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("invalid padding bytes")
	}
	n := int(data[len(data)-1])
	if n == 0 || n > size || !bytes.Equal(data[len(data)-n:], bytes.Repeat(data[len(data)-1:], n)) {
		return nil, errors.New("invalid padding bytes")
	}
	return data[:len(data)-n], nil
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
