package quictransport

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// CreateLabCertificates creates a private lab CA and a relay server certificate.
// Files are exclusive: an existing CA/key is never silently replaced.
func CreateLabCertificates(dir, hosts string) error {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	names := []string{"ca.crt", "ca.key", "relay.crt", "relay.key"}
	for _, name := range names {
		if _, e := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(e) {
			return fmt.Errorf("refusing to overwrite %s", filepath.Join(dir, name))
		}
	}
	now := time.Now()
	serial := func() *big.Int {
		n, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if e != nil {
			return big.NewInt(now.UnixNano())
		}
		return n
	}
	caPub, caPriv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	ca := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "croc QUIC lab CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, caPub, caPriv)
	if e != nil {
		return e
	}
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	leaf := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "croc QUIC lab relay"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	for _, host := range strings.Split(hosts, ",") {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		if ip := net.ParseIP(host); ip != nil {
			leaf.IPAddresses = append(leaf.IPAddresses, ip)
		} else {
			leaf.DNSNames = append(leaf.DNSNames, host)
		}
	}
	if len(leaf.IPAddresses)+len(leaf.DNSNames) == 0 {
		return fmt.Errorf("at least one host/IP is required")
	}
	der, e := x509.CreateCertificate(rand.Reader, leaf, ca, pub, caPriv)
	if e != nil {
		return e
	}
	caKey, e := x509.MarshalPKCS8PrivateKey(caPriv)
	if e != nil {
		return e
	}
	key, e := x509.MarshalPKCS8PrivateKey(priv)
	if e != nil {
		return e
	}
	values := [][]byte{pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: caKey}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})}
	for i, name := range names {
		mode := os.FileMode(0644)
		if strings.HasSuffix(name, ".key") {
			mode = 0600
		}
		f, e := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if e != nil {
			return e
		}
		_, e = f.Write(values[i])
		ce := f.Close()
		if e != nil {
			return e
		}
		if ce != nil {
			return ce
		}
	}
	return nil
}
