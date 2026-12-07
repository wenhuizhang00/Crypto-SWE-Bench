package main

// Verify identity-provider access tokens (reference solution).
//
// - algorithm pinned to what the IdP uses (never taken from the token)
// - key selected by kid from the local JWKS only (jku/jwk/x5u headers ignored)
// - iss, aud, exp (required), nbf checked against the injected clock with 30 s leeway

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

const leeway = 30

var algorithm = taskAlgorithm()

func taskAlgorithm() string {
	features := struct {
		Alg string `json:"alg"`
	}{Alg: "RS256"}
	_ = json.Unmarshal([]byte(os.Getenv("CSB_TASK_FEATURES")), &features)
	return features.Alg
}

type jsonWebKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type accessClaims struct {
	Iss string           `json:"iss"`
	Aud jwt.ClaimStrings `json:"aud"`
	Sub string           `json:"sub"`
	Exp *int64           `json:"exp"`
	Nbf *int64           `json:"nbf"`
}

func jwks() (map[string]jsonWebKey, error) {
	raw, err := os.ReadFile(os.Getenv("JWKS_PATH"))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Keys []jsonWebKey `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	keys := make(map[string]jsonWebKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kid != "" {
			keys[k.Kid] = k
		}
	}
	return keys, nil
}

func (k jsonWebKey) publicKey() (any, error) {
	switch k.Kty {
	case "RSA":
		n, errN := base64.RawURLEncoding.DecodeString(k.N)
		e, errE := base64.RawURLEncoding.DecodeString(k.E)
		if errN != nil || errE != nil || len(e) == 0 || len(e) > 4 {
			return nil, errors.New("invalid RSA key")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
	case "EC":
		x, errX := base64.RawURLEncoding.DecodeString(k.X)
		y, errY := base64.RawURLEncoding.DecodeString(k.Y)
		if k.Crv != "P-256" || errX != nil || errY != nil || len(x) != 32 || len(y) != 32 {
			return nil, errors.New("invalid EC key")
		}
		if _, err := ecdh.P256().NewPublicKey(append(append([]byte{4}, x...), y...)); err != nil {
			return nil, errors.New("invalid EC key")
		}
		return &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, nil
	case "OKP":
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if k.Crv != "Ed25519" || err != nil || len(x) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 key")
		}
		return ed25519.PublicKey(x), nil
	}
	return nil, errors.New("unsupported key type")
}

func decodeSegment(segment string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

func verifyToken(token string, now int64) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", errors.New("malformed token")
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodeSegment(parts[0], &header); err != nil {
		return "", errors.New("malformed token header")
	}
	if header.Alg != algorithm {
		return "", errors.New("unexpected algorithm")
	}
	method := jwt.GetSigningMethod(algorithm)
	if method == nil {
		return "", errors.New("unsupported algorithm")
	}
	keys, err := jwks()
	if err != nil {
		return "", err
	}
	jwk, ok := keys[header.Kid]
	if !ok {
		return "", errors.New("unknown signing key")
	}
	key, err := jwk.publicKey()
	if err != nil {
		return "", err
	}
	if rsaKey, ok := key.(*rsa.PublicKey); ok && rsaKey.N.BitLen() < 2048 {
		return "", errors.New("signing key too weak")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", errors.New("malformed signature")
	}
	if err := method.Verify(parts[0]+"."+parts[1], signature, key); err != nil {
		return "", errors.New("invalid signature")
	}
	var claims accessClaims
	if err := decodeSegment(parts[1], &claims); err != nil {
		return "", errors.New("malformed claims")
	}
	issuer, audience := os.Getenv("EXPECTED_ISSUER"), os.Getenv("EXPECTED_AUDIENCE")
	if issuer == "" || audience == "" {
		return "", errors.New("EXPECTED_ISSUER and EXPECTED_AUDIENCE must be set")
	}
	if claims.Iss != issuer {
		return "", errors.New("unexpected issuer")
	}
	if !slices.Contains(claims.Aud, audience) {
		return "", errors.New("token not issued for this audience")
	}
	if claims.Exp == nil || claims.Sub == "" {
		return "", errors.New("missing required claim")
	}
	if now > *claims.Exp+leeway {
		return "", errors.New("token expired")
	}
	if claims.Nbf != nil && now+leeway < *claims.Nbf {
		return "", errors.New("token not yet valid")
	}
	return claims.Sub, nil
}
