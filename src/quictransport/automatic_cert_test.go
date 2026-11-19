package quictransport

import (
	"bytes"
	"context"
	"crypto/x509"
	"testing"
)

func TestAutomaticIdentityIsFreshForEachProcessManager(t *testing.T) {
	a, err := New(context.Background(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := New(context.Background(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	x, y := a.serverTLS.Certificates[0], b.serverTLS.Certificates[0]
	if bytes.Equal(x.Certificate[0], y.Certificate[0]) {
		t.Fatal("relay identity was reused")
	}
	cert, err := x509.ParseCertificate(x.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if cert.PublicKeyAlgorithm != x509.Ed25519 {
		t.Fatal("unexpected automatic identity algorithm")
	}
}

func TestDNSRejectsStreamFallback(t *testing.T) {
	if _, err := UDPResolver().Dial(context.Background(), "tcp", "127.0.0.1:53"); err == nil {
		t.Fatal("DNS stream fallback accepted")
	}
}
