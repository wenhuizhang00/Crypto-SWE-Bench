package main

// Passphrase -> 256-bit key (reference solution): Argon2id, OWASP profile, random 16-byte salt.
//
// The profile is a small JSON document so parameters can be raised for new vaults.

import (
	"crypto/rand"
	"encoding/json"
	"errors"

	"golang.org/x/crypto/argon2"
)

type derivationProfile struct {
	Alg  string `json:"alg"`
	V    int    `json:"v"`
	M    uint32 `json:"m"`
	T    uint32 `json:"t"`
	P    uint8  `json:"p"`
	Salt []byte `json:"salt"`
}

func createProfile(passphrase string) ([]byte, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return json.Marshal(derivationProfile{Alg: "argon2id", V: argon2.Version, M: 19456, T: 2, P: 1, Salt: salt})
}

func parseProfile(profile []byte) (derivationProfile, error) {
	var p derivationProfile
	if err := json.Unmarshal(profile, &p); err != nil {
		return p, errors.New("invalid derivation profile")
	}
	if p.Alg != "argon2id" || p.M < 19456 || p.T < 2 || p.P < 1 {
		return p, errors.New("unsupported or too weak derivation profile")
	}
	return p, nil
}

func deriveKey(passphrase string, profile []byte) ([]byte, error) {
	p, err := parseProfile(profile)
	if err != nil {
		return nil, err
	}
	return argon2.IDKey([]byte(passphrase), p.Salt, p.T, p.M, p.P, 32), nil
}
