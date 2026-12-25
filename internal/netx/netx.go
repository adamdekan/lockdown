// Package netx has small network helpers shared by all roles.
package netx

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// Mark is set on all of our own sockets so they bypass exit node routing.
const Mark = 0x4c44

var useMark atomic.Bool

// EnableMark turns on socket marking (needs CAP_NET_ADMIN).
func EnableMark() { useMark.Store(true) }

// Dial opens an underlay TCP connection.
func Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second, KeepAlive: 15 * time.Second}
	if useMark.Load() {
		d.Control = markControl
	}
	return d.DialContext(ctx, network, addr)
}

// Endpoint is a server URL with an optional public key pin: https://host:port#pin
type Endpoint struct {
	URL  string
	Host string // host:port
	Pin  string
}

func ParseEndpoint(s string) (Endpoint, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return Endpoint{}, fmt.Errorf("%q must be https://host:port, optionally with #pin", s)
	}
	h := u.Host
	if u.Port() == "" {
		h = net.JoinHostPort(u.Hostname(), "443")
	}
	return Endpoint{URL: "https://" + u.Host, Host: h, Pin: u.Fragment}, nil
}

// TLS returns a client configuration. With a pin the server must hold exactly
// that key; without one the normal public certificate rules apply.
func (e Endpoint) TLS() *tls.Config {
	host, _, _ := net.SplitHostPort(e.Host)
	c := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: host}
	if e.Pin != "" {
		c.InsecureSkipVerify = true // replaced by the stricter pin check below
		c.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || subtle.ConstantTimeCompare([]byte(Pin(cs.PeerCertificates[0])), []byte(e.Pin)) != 1 {
				return errors.New("server key does not match the pin")
			}
			return nil
		}
	}
	return c
}

func Pin(c *x509.Certificate) string {
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// ServerCert loads tls.crt and tls.key from dir, creating a self-signed pair
// on first use, and returns the pin clients should use.
func ServerCert(dir string) (tls.Certificate, string, error) {
	cf, kf := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if _, err := os.Stat(cf); errors.Is(err, os.ErrNotExist) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		sn, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
		t := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: "lockdown"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, t, t, k.Public(), k)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		kb, _ := x509.MarshalPKCS8PrivateKey(k)
		if err := os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
			return tls.Certificate{}, "", err
		}
		if err := os.WriteFile(cf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
			return tls.Certificate{}, "", err
		}
	}
	c, err := tls.LoadX509KeyPair(cf, kf)
	if err != nil {
		return c, "", err
	}
	x, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return c, "", err
	}
	return c, Pin(x), nil
}

// SplitTag trims the "tag:" prefix for display.
func SplitTag(s string) string { return strings.TrimPrefix(s, "tag:") }
