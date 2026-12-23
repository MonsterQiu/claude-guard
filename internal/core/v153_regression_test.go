package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"testing"
	"time"
)

type testCert struct {
	*x509.Certificate
	key *ecdsa.PrivateKey
}

func (c testCert) pin() string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// newTestCert issues a certificate for 127.0.0.1, signed by issuer, or by itself if that is nil.
func newTestCert(t *testing.T, name string, isCA bool, issuer *testCert) testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	}
	parent, signer := tmpl, key
	if issuer != nil {
		parent, signer = issuer.Certificate, issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCert{Certificate: cert, key: key}
}

// Review 14: a server passed for the node pinned by certificate if it only sent the node's
// certificate, which anyone can get from it, along with one of its own.
func TestV153_PinIsOfTheServersOwnCertificate(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	node := newTestCert(t, "node", false, nil)
	other := newTestCert(t, "another server", false, nil)
	ca := newTestCert(t, "the seller", true, nil)
	middle := newTestCert(t, "the seller's second", true, &ca)
	issued := newTestCert(t, "node of the seller", false, &middle)

	for _, tc := range []struct {
		name string
		sent []testCert // the first is the server's own
		pin  string
		ok   bool
	}{
		{"the node", []testCert{node}, node.pin(), true},
		{"another server", []testCert{other}, node.pin(), false},
		{"another server that sends the node's certificate too", []testCert{other, node}, node.pin(), false},
		{"another server that sends the seller's certificate too", []testCert{other, ca}, ca.pin(), false},
		{"a node pinned by the seller's certificate", []testCert{issued, middle, ca}, ca.pin(), true},
		{"without the one in between", []testCert{issued, ca}, ca.pin(), false},
		{"a pin that cannot be read", []testCert{node}, "???", false},
	} {
		server := tls.Certificate{PrivateKey: tc.sent[0].key}
		for _, c := range tc.sent {
			server.Certificate = append(server.Certificate, c.Raw)
		}
		near, far := net.Pipe()
		go func() {
			defer far.Close()
			_ = tls.Server(far, &tls.Config{Certificates: []tls.Certificate{server}}).Handshake()
		}()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		conn, err := NewRelayServer(UpstreamConfig{}, nil).wrapUpstreamTLS(ctx, near, UpstreamConfig{Host: "127.0.0.1", Port: 443, SPKIPin: tc.pin})
		cancel()
		if (err == nil) != tc.ok {
			t.Errorf("%s: error %v, want accepted = %v", tc.name, err, tc.ok)
		}
		if conn != nil {
			near.Close()
		}
	}
}
