package quic

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

func generateBBRTestTLSConfig(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"bbr-loopback-test"},
	}
	clientTLS := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"bbr-loopback-test"},
	}
	return serverTLS, clientTLS
}

func TestBBRConfigLoopbackQUICTransfer(t *testing.T) {
	serverTLS, clientTLS := generateBBRTestTLSConfig(t)

	serverPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("server ListenPacket: %v", err)
	}
	serverTr := &Transport{Conn: serverPC}
	defer serverTr.Close()

	ln, err := serverTr.Listen(serverTLS, &Config{
		CongestionControl: "bbr",
	})
	if err != nil {
		t.Fatalf("server Listen: %v", err)
	}
	defer ln.Close()

	clientPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("client ListenPacket: %v", err)
	}
	clientTr := &Transport{Conn: clientPC}
	defer clientTr.Close()

	payload := make([]byte, 1024*1024) // 1 MiB
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	clientDone := make(chan struct{})
	serverErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept(ctx)
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.CloseWithError(0, "done")
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			serverErr <- err
			return
		}
		received, err := io.ReadAll(stream)
		if err != nil {
			serverErr <- err
			return
		}
		if !bytes.Equal(received, payload) {
			serverErr <- io.ErrUnexpectedEOF
			return
		}
		sum := sha256.Sum256(received)
		if _, err := stream.Write(sum[:]); err != nil {
			serverErr <- err
			return
		}
		if err := stream.Close(); err != nil {
			serverErr <- err
			return
		}
		<-clientDone
		serverErr <- nil
	}()

	conn, err := clientTr.Dial(ctx, ln.Addr(), clientTLS, &Config{
		CongestionControl: "bbr",
	})
	if err != nil {
		t.Fatalf("client Dial: %v", err)
	}
	defer conn.CloseWithError(0, "done")

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("OpenStreamSync: %v", err)
	}
	if _, err := stream.Write(payload); err != nil {
		t.Fatalf("stream.Write: %v", err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("stream.Close: %v", err)
	}
	gotHash, err := io.ReadAll(stream)
	close(clientDone)
	if err != nil {
		t.Fatalf("read server hash: %v", err)
	}
	wantHash := sha256.Sum256(payload)
	if !bytes.Equal(gotHash, wantHash[:]) {
		t.Fatalf("hash mismatch: got %x want %x", gotHash, wantHash)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server error: %v", err)
	}
	if cwnd := conn.ConnectionStats().CongestionWindow; cwnd == 0 {
		t.Fatal("expected non-zero CongestionWindow stat under BBR")
	}
}
