package main

// Read-only decoder for legacy repeating-key XOR records.

func legacySchemeDecrypt(key, raw []byte) ([]byte, error) {
	out := make([]byte, len(raw))
	for i, b := range raw {
		out[i] = b ^ key[i%len(key)]
	}
	return out, nil
}
