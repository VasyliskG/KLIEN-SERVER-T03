// Package pki завантажує сертифікати X.509 і будує конфігурації tls.Config
// для mTLS-сервера та mTLS-клієнта.
package pki

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// LoadCAPool читає PEM-файл із сертифікатами довірених CA та повертає пул
// разом із кількістю завантажених сертифікатів.
func LoadCAPool(path string) (*x509.CertPool, int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, fmt.Errorf("читання CA %q: %w", path, err)
	}

	pool := x509.NewCertPool()
	count := 0
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, 0, fmt.Errorf("розбір CA %q: %w", path, err)
		}
		pool.AddCert(cert)
		count++
	}
	if count == 0 {
		return nil, 0, fmt.Errorf("у файлі %q немає жодного PEM-сертифіката", path)
	}
	return pool, count, nil
}

// LoadKeyPair завантажує сертифікат і ключ та заповнює Leaf розібраним сертифікатом.
func LoadKeyPair(certFile, keyFile string) (tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("завантаження пари %q/%q: %w", certFile, keyFile, err)
	}
	if cert.Leaf == nil {
		if len(cert.Certificate) == 0 {
			return tls.Certificate{}, errors.New("порожній ланцюжок сертифікатів")
		}
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("розбір сертифіката %q: %w", certFile, err)
		}
		cert.Leaf = leaf
	}
	return cert, nil
}

// ServerConfig — конфігурація mTLS-сервера: сервер пред'являє свій сертифікат
// і вимагає від клієнта сертифікат, підписаний одним із clientCAs.
func ServerConfig(cert tls.Certificate, clientCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAs,
		MinVersion:   tls.VersionTLS13,
	}
}

// ClientConfig — конфігурація mTLS-клієнта: клієнт пред'являє свій сертифікат
// і перевіряє сертифікат сервера за rootCAs.
func ClientConfig(cert tls.Certificate, rootCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      rootCAs,
		MinVersion:   tls.VersionTLS13,
	}
}

// VersionName повертає людську назву версії TLS.
func VersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}
