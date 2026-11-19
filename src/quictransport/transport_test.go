package quictransport

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestRelayMultiplexAndStreamOwnership(t *testing.T) {
	dir := t.TempDir()
	if e := CreateLabCertificates(dir, "127.0.0.1"); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	m, e := New(ctx, Config{CAFile: filepath.Join(dir, "ca.crt"), CertFile: filepath.Join(dir, "relay.crt"), KeyFile: filepath.Join(dir, "relay.key")})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if e = m.Bind("127.0.0.1:0"); e != nil {
		t.Fatal(e)
	}
	base := m.server.Addr().String()
	l, e := m.Listen(ctx, "quic", base)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	l2, e := m.Listen(ctx, "quic", "127.0.0.1:12")
	if e != nil {
		t.Fatal(e)
	}
	defer l2.Close()
	m.RegisterPorts(base, []string{"12"})
	first, e := m.Dial(ctx, base)
	if e != nil {
		t.Fatal(e)
	}
	peer, e := l.Accept()
	if e != nil {
		t.Fatal(e)
	}
	_ = first.Close()
	_ = peer.Close()
	second, e := m.Dial(ctx, "127.0.0.1:12")
	if e != nil {
		t.Fatal(e)
	}
	defer second.Close()
	other, e := l2.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	go func() { _, _ = other.Write([]byte("still alive")) }()
	b := make([]byte, 11)
	if _, e = io.ReadFull(second, b); e != nil {
		t.Fatal(e)
	}
	if string(b) != "still alive" {
		t.Fatal(string(b))
	}
	m.mu.Lock()
	count := len(m.pools)
	m.mu.Unlock()
	if count != 1 {
		t.Fatalf("expected one pooled QUIC connection, got %d", count)
	}
	if _, ok := second.RemoteAddr().(*net.UDPAddr); !ok {
		t.Fatal("transport is not UDP")
	}
}
func TestLabCertificateDoesNotOverwrite(t *testing.T) {
	dir := t.TempDir()
	if e := CreateLabCertificates(dir, "localhost"); e != nil {
		t.Fatal(e)
	}
	if e := CreateLabCertificates(dir, "localhost"); e == nil {
		t.Fatal("overwrote lab CA")
	}
}
