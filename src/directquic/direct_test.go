package directquic

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"testing"
	"time"
)

func TestICEQUICStreams(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	config := Config{Streams: 4, IncludeLoopback: true, BindIP: "127.0.0.1"}
	l, e := Listen(ctx, key, config)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	type result struct {
		b *Bundle
		e error
	}
	received := make(chan result, 1)
	go func() { b, e := Dial(ctx, key, l.Offer(), config, l.Answer); received <- result{b, e} }()
	sender, e := l.Accept(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer sender.Close()
	r := <-received
	if r.e != nil {
		t.Fatal(r.e)
	}
	defer r.b.Close()
	// Closing one logical stream must leave the other streams usable.
	_ = sender.Connections[0].Close()
	_ = r.b.Connections[0].Close()
	for i := 1; i < 4; i++ {
		payload := bytes.Repeat([]byte{byte(i), 42, 17, 99}, 40000)
		done := make(chan error, 1)
		go func() { _, e := sender.Connections[i].Write(payload); done <- e }()
		got := make([]byte, len(payload))
		if _, e = io.ReadFull(r.b.Connections[i], got); e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(got, payload) {
			t.Fatal("payload mismatch")
		}
		if e = <-done; e != nil {
			t.Fatal(e)
		}
	}
}
func TestSignalRejectsTamperingAndCrossSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	key := bytes.Repeat([]byte{7}, 32)
	l, e := Listen(ctx, key, Config{Streams: 1, IncludeLoopback: true, BindIP: "127.0.0.1"})
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	var auth AuthenticationError
	if _, e = Parse(l.Offer()+"x", key); !errors.As(e, &auth) {
		t.Fatalf("expected authentication error, got %v", e)
	}
	wrong := bytes.Repeat([]byte{8}, 32)
	if _, e = Parse(l.Offer(), wrong); !errors.As(e, &auth) {
		t.Fatalf("wrong session key accepted: %v", e)
	}
	s, e := Parse(l.Offer(), key)
	if e != nil {
		t.Fatal(e)
	}
	s.ID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	raw, e := sign(key, s)
	if e != nil {
		t.Fatal(e)
	}
	if e = l.Answer(raw); !errors.As(e, &auth) {
		t.Fatalf("stale answer accepted: %v", e)
	}
}
func TestPinnedIdentityRejectsWrongCertificate(t *testing.T) {
	a, pin, e := identity()
	if e != nil {
		t.Fatal(e)
	}
	b, _, e := identity()
	if e != nil {
		t.Fatal(e)
	}
	cfg := pinned(a, pin, false)
	if e = cfg.VerifyPeerCertificate(a.Certificate, nil); e != nil {
		t.Fatal(e)
	}
	if e = cfg.VerifyPeerCertificate(b.Certificate, nil); e == nil {
		t.Fatal("mismatched certificate accepted")
	}
}
