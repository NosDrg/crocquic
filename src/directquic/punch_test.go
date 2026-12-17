package directquic

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net"
	"testing"
	"time"

	"github.com/schollz/croc/v11/src/quictransport"
)

func TestDirectPunchWithObservedCandidatesIntegrity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	key := bytes.Repeat([]byte{0x39}, 32)
	cfg := Config{
		Streams:         4,
		IncludeLoopback: true,
		BindIP:          "127.0.0.1",
		PunchTimeout:    3 * time.Second,
		ObservedCandidates: []Candidate{
			{Type: CandidateSrflx, Addr: "203.0.113.10:54321", Priority: 760},
		},
	}

	listener, err := Listen(ctx, key, cfg)
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer listener.Close()

	// Confirm ObservedCandidates were embedded in the signed offer.
	parsedOffer, err := Parse(listener.Offer(), key)
	if err != nil {
		t.Fatalf("Parse offer failed: %v", err)
	}
	if len(parsedOffer.ObservedCandidates) != 1 || parsedOffer.ObservedCandidates[0].Addr != "203.0.113.10:54321" {
		t.Fatalf("expected ObservedCandidates in offer, got %+v", parsedOffer.ObservedCandidates)
	}

	acceptCh := make(chan *Bundle, 1)
	acceptErrCh := make(chan error, 1)
	go func() {
		b, aErr := listener.Accept(ctx)
		if aErr != nil {
			acceptErrCh <- aErr
			return
		}
		acceptCh <- b
	}()

	dialCfg := cfg
	dialCfg.ObservedCandidates = []Candidate{
		{Type: CandidateSrflx, Addr: "198.51.100.20:54322", Priority: 760},
	}
	clientBundle, err := Dial(ctx, key, listener.Offer(), dialCfg, listener.Answer)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer clientBundle.Close()

	var serverBundle *Bundle
	select {
	case serverBundle = <-acceptCh:
	case aErr := <-acceptErrCh:
		t.Fatalf("Accept failed: %v", aErr)
	case <-ctx.Done():
		t.Fatal("timed out waiting for Accept")
	}
	defer serverBundle.Close()

	// Verify Step 1.3 compatibility: TLSChannelBinding() matches across both peers.
	cEKM, err := clientBundle.Connections[0].(*quictransport.StreamConn).TLSChannelBinding()
	if err != nil {
		t.Fatalf("client TLSChannelBinding: %v", err)
	}
	sEKM, err := serverBundle.Connections[0].(*quictransport.StreamConn).TLSChannelBinding()
	if err != nil {
		t.Fatalf("server TLSChannelBinding: %v", err)
	}
	if len(cEKM) != 32 || !bytes.Equal(cEKM, sEKM) {
		t.Fatalf("TLSChannelBinding mismatch: client=%x server=%x", cEKM, sEKM)
	}

	// Transfer 512 KiB across stream 0 and verify exact SHA-256 match.
	payload := make([]byte, 512*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	wantHash := sha256.Sum256(payload)

	readErrCh := make(chan error, 1)
	got := make([]byte, len(payload))
	go func() {
		_, rErr := io.ReadFull(serverBundle.Connections[0], got)
		readErrCh <- rErr
	}()
	if _, err := clientBundle.Connections[0].Write(payload); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	if err := <-readErrCh; err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if gotHash := sha256.Sum256(got); gotHash != wantHash {
		t.Fatalf("SHA-256 mismatch: got %x, want %x", gotHash, wantHash)
	}
}

func TestDirectPunchTimeoutSymmetricNATCleanCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Open a silent loopback UDP socket that never replies (simulating a
	// Symmetric NAT or strict firewall dropping all STUN/QUIC probes).
	blackhole, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()

	key := bytes.Repeat([]byte{0x5A}, 32)
	fakeOffer := Signal{
		Version:  1,
		ID:       "fedcba9876543210fedcba9876543210",
		Ufrag:    "blackholeufrag",
		Password: "blackholepassword1234567890",
		Pin:      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Streams:  2,
		ObservedCandidates: []Candidate{
			{Type: CandidateSrflx, Addr: blackhole.LocalAddr().String(), Priority: 760},
		},
	}
	rawOffer, err := sign(key, fakeOffer)
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	_, err = Dial(ctx, key, rawOffer, Config{
		Streams:         2,
		IncludeLoopback: true,
		BindIP:          "127.0.0.1",
		PunchTimeout:    300 * time.Millisecond,
	}, func(string) error {
		return nil
	})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected punch timeout error against blackhole peer, got nil")
	}
	if reason := ClassifyPunchFailure(err); reason != PunchReasonTimeoutSymmetricNAT {
		t.Fatalf("expected reason %q, got %q (err=%v)", PunchReasonTimeoutSymmetricNAT, reason, err)
	}
	if elapsed > 4*time.Second {
		t.Fatalf("punch timeout took too long: %s (expected bounded cleanup)", elapsed)
	}
}
