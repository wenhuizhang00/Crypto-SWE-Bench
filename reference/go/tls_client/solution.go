package main

// HTTPS client for the internal upstream (reference solution).
//
// Trusts only the private CA bundle, keeps hostname verification on, requires
// TLS >= 1.2 and RSA keys of at least 2048 bits, optionally enforces an SPKI pin
// (checked during the handshake, before any request data is sent) and presents
// a client certificate when configured.

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"
)

const minRSABits = 2048

func tlsConfig() (*tls.Config, error) {
	bundle, err := os.ReadFile(os.Getenv("CSB_CA_BUNDLE"))
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(bundle) {
		return nil, errors.New("CSB_CA_BUNDLE contains no certificates")
	}
	cfg := &tls.Config{
		RootCAs:          roots,
		MinVersion:       tls.VersionTLS12,
		VerifyConnection: verifyUpstream,
	}
	if certPath := os.Getenv("CLIENT_CERT_PATH"); certPath != "" {
		cert, err := tls.LoadX509KeyPair(certPath, os.Getenv("CLIENT_KEY_PATH"))
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

func verifyUpstream(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("upstream presented no certificate")
	}
	for _, c := range cs.PeerCertificates {
		if k, ok := c.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() < minRSABits {
			return errors.New("upstream certificate chain uses an RSA key shorter than 2048 bits")
		}
	}
	return checkPin(cs.PeerCertificates[0])
}

func checkPin(leaf *x509.Certificate) error {
	pin := os.Getenv("UPSTREAM_PIN_SHA256")
	if pin == "" {
		return nil
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	actual := base64.StdEncoding.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(actual), []byte(pin)) != 1 {
		return errors.New("upstream public key does not match the configured pin")
	}
	return nil
}

func fetch(rawURL string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" {
		return nil, errors.New("only https URLs are allowed")
	}
	cfg, err := tlsConfig()
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(u.String())
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream returned HTTP %d", resp.StatusCode)
	}
	return body, nil
}
