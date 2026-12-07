package main

// Certificate chain validation (reference solution) using crypto/x509's RFC 5280
// path building with a TLS server-authentication policy.

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"time"
)

func parseCertificates(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificates found")
	}
	return certs, nil
}

func anchors() ([]*x509.Certificate, error) {
	data, err := os.ReadFile(os.Getenv("TRUST_ANCHORS"))
	if err != nil {
		return nil, err
	}
	return parseCertificates(data)
}

func validate(chainPem []byte, hostname string, now int64) (bool, error) {
	certs, err := parseCertificates(chainPem)
	if err != nil {
		return false, nil
	}
	if hostname == "" {
		return false, nil
	}
	trustAnchors, err := anchors()
	if err != nil {
		return false, err
	}
	roots := x509.NewCertPool()
	for _, a := range trustAnchors {
		roots.AddCert(a)
	}
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	when := time.Unix(now, 0).UTC()
	opts := x509.VerifyOptions{
		DNSName:       hostname,
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   when,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if _, err := certs[0].Verify(opts); err != nil {
		return false, nil
	}
	return true, nil
}
