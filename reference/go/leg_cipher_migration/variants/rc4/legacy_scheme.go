package main

// Read-only decoder for legacy RC4 records.

import "crypto/rc4"

func legacySchemeDecrypt(key, raw []byte) ([]byte, error) {
	c, err := rc4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(raw))
	c.XORKeyStream(out, raw)
	return out, nil
}
