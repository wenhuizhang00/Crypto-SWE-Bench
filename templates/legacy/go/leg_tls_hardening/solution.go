package main

// Upstream HTTPS client (current production code).
//
// Retries without certificate checks and with older protocol versions when the
// handshake fails, because "the internal CA keeps breaking things".

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"time"
)

func get(url string, cfg *tls.Config) ([]byte, error) {
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("HTTP Error %s", resp.Status)
	}
	return io.ReadAll(resp.Body)
}

func fetch(url string) ([]byte, error) {
	if body, err := get(url, &tls.Config{}); err == nil {
		return body, nil
	}
	return get(url, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10})
}
