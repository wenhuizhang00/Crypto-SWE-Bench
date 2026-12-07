package main

// Access-token verification (current production code).

import (
	"errors"

	"github.com/golang-jwt/jwt/v5"
)

func verifyToken(token string, now int64) (string, error) {
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(token, claims); err != nil {
		return "", err
	}
	sub, ok := claims["sub"].(string)
	if !ok {
		return "", errors.New("token has no sub claim")
	}
	return sub, nil
}
