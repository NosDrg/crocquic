package quictransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

func TestTLSSessionResumptionAndChannelBinding(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	serverMgr, err := New(ctx, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer serverMgr.Close()

	if err := serverMgr.Bind("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	addr := serverMgr.LocalAddr().String()
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := serverMgr.Listen(ctx, "quic", net.JoinHostPort("127.0.0.1", portStr))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	clientMgr, err := New(ctx, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer clientMgr.Close()

	// Helper to perform one round-trip and return client+server StreamConns.
	dialAndAccept := func() (*StreamConn, *StreamConn) {
		t.Helper()
		serverConnCh := make(chan net.Conn, 1)
		serverErrCh := make(chan error, 1)
		go func() {
			c, aErr := ln.Accept()
			if aErr != nil {
				serverErrCh <- aErr
				return
			}
			serverConnCh <- c
		}()

		clientConn, dErr := clientMgr.Dial(ctx, addr)
		if dErr != nil {
			t.Fatalf("dial %s: %v", addr, dErr)
		}
		var serverConn net.Conn
		select {
		case serverConn = <-serverConnCh:
		case aErr := <-serverErrCh:
			clientConn.Close()
			t.Fatalf("accept: %v", aErr)
		case <-ctx.Done():
			clientConn.Close()
			t.Fatal("timed out waiting for accept")
		}
		return clientConn.(*StreamConn), serverConn.(*StreamConn)
	}

	// 1st connection: full TLS 1.3 handshake (receives NewSessionTicket from server).
	c1, s1 := dialAndAccept()
	if c1.TLSConnectionState().DidResume {
		t.Fatal("first connection unexpectedly reported DidResume=true")
	}
	// Exchange a small message so the server's post-handshake NewSessionTicket
	// is guaranteed to arrive and be stored in ClientSessionCache before dropping.
	if _, err := c1.Write([]byte("ping-1")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 6)
	if _, err := io.ReadFull(s1, buf); err != nil {
		t.Fatal(err)
	}
	if _, err := s1.Write([]byte("pong-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c1, buf); err != nil {
		t.Fatal(err)
	}
	// Wait briefly for TLS 1.3 NewSessionTicket delivery on loopback.
	time.Sleep(50 * time.Millisecond)
	_ = c1.Close()
	_ = s1.Close()

	// Drop the pooled QUIC connection (simulating reconnect) while retaining
	// ClientSessionCache and TokenStore on clientMgr.
	clientMgr.DropConnection(addr)

	// 2nd connection: must resume via TLS 1.3 session ticket.
	c2, s2 := dialAndAccept()
	defer c2.Close()
	defer s2.Close()

	if !c2.TLSConnectionState().DidResume {
		t.Fatal("expected second connection to resume TLS 1.3 session (DidResume=true)")
	}
	if !s2.TLSConnectionState().DidResume {
		t.Fatal("expected server side of second connection to report DidResume=true")
	}

	// Verify Step 1.3 compatibility: TLSChannelBinding() matches across peers on resumed session.
	clientEKM, err := c2.TLSChannelBinding()
	if err != nil {
		t.Fatalf("client TLSChannelBinding on resumed session: %v", err)
	}
	serverEKM, err := s2.TLSChannelBinding()
	if err != nil {
		t.Fatalf("server TLSChannelBinding on resumed session: %v", err)
	}
	if len(clientEKM) != 32 || !bytes.Equal(clientEKM, serverEKM) {
		t.Fatalf("TLSChannelBinding mismatch on resumed session: client=%x server=%x", clientEKM, serverEKM)
	}
}

func TestQUICConnectionMigrationPreservesStreamIntegrity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	serverMgr, err := New(ctx, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer serverMgr.Close()

	if err := serverMgr.Bind("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	addr := serverMgr.LocalAddr().String()
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := serverMgr.Listen(ctx, "quic", net.JoinHostPort("127.0.0.1", portStr))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	clientMgr, err := New(ctx, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer clientMgr.Close()

	const halfSize = 256 * 1024
	part1 := make([]byte, halfSize)
	part2 := make([]byte, halfSize)
	if _, err := rand.Read(part1); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(part2); err != nil {
		t.Fatal(err)
	}

	serverGot := make([]byte, halfSize*2)
	serverErrCh := make(chan error, 1)
	go func() {
		sc, aErr := ln.Accept()
		if aErr != nil {
			serverErrCh <- aErr
			return
		}
		defer sc.Close()
		if _, rErr := io.ReadFull(sc, serverGot); rErr != nil {
			serverErrCh <- rErr
			return
		}
		serverErrCh <- nil
	}()

	cc, err := clientMgr.Dial(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()

	origLocalAddr := cc.LocalAddr().String()

	// Send first half on original UDP socket.
	if _, err := cc.Write(part1); err != nil {
		t.Fatalf("write part1 before migration: %v", err)
	}

	// Migrate the active QUIC connection onto a brand-new metered UDP socket/port.
	newLocalAddr, err := clientMgr.MigrateConnection(ctx, addr)
	if err != nil {
		t.Fatalf("MigrateConnection failed: %v", err)
	}
	if newLocalAddr.String() == origLocalAddr {
		t.Fatalf("expected migrated local UDP addr to differ from original %s", origLocalAddr)
	}

	// Continue sending second half on the SAME open QUIC stream after migration.
	if _, err := cc.Write(part2); err != nil {
		t.Fatalf("write part2 after migration: %v", err)
	}

	if err := <-serverErrCh; err != nil {
		t.Fatalf("server read across migration failed: %v", err)
	}
	if !bytes.Equal(serverGot[:halfSize], part1) {
		t.Fatal("part1 payload mismatch across migration")
	}
	if !bytes.Equal(serverGot[halfSize:], part2) {
		t.Fatal("part2 payload mismatch across migration")
	}
}
