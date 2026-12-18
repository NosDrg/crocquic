package quictransport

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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
)

func TestNormalizeCongestionControlAndOptionsClone(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "", want: "cubic"},
		{in: "cubic", want: "cubic"},
		{in: "CUBIC", want: "cubic"},
		{in: " bbr ", want: "bbr"},
		{in: "BBR", want: "bbr"},
		{in: "reno", wantErr: true},
		{in: "foo", wantErr: true},
	}
	for _, tc := range cases {
		got, err := NormalizeCongestionControl(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("NormalizeCongestionControl(%q) expected error, got %q", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("NormalizeCongestionControl(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("NormalizeCongestionControl(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	bbrCfg := OptionsWithCongestionControl("bbr")
	if bbrCfg.CongestionControl != "bbr" {
		t.Fatalf("expected bbr config, got %q", bbrCfg.CongestionControl)
	}
	if cloned := bbrCfg.Clone(); cloned.CongestionControl != "bbr" {
		t.Fatalf("Clone() dropped CongestionControl: got %q", cloned.CongestionControl)
	}
	if cubicCfg := OptionsWithCongestionControl("cubic"); cubicCfg.CongestionControl != "" {
		t.Fatalf("expected default cubic config to keep empty CongestionControl, got %q", cubicCfg.CongestionControl)
	}

	m, err := New(context.Background(), Config{CongestionControl: "bbr"})
	if err != nil {
		t.Fatalf("New(bbr): %v", err)
	}
	defer m.Close()
	if m.CongestionControl() != "bbr" {
		t.Fatalf("Manager.CongestionControl() = %q, want bbr", m.CongestionControl())
	}

	if _, err := New(context.Background(), Config{CongestionControl: "bogus"}); err == nil {
		t.Fatal("New(bogus) expected error, got nil")
	}
}

// lossyPacketConn wraps a UDP PacketConn to inject deterministic one-way delay
// and periodic packet loss after the handshake packets for lossy-WAN A/B tests.
type lossyPacketConn struct {
	net.PacketConn
	oneWayDelay time.Duration
	dropEveryN  uint64
	skipInitial uint64
	sentCount   atomic.Uint64
	closed      atomic.Bool
	wg          sync.WaitGroup
}

func (c *lossyPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	seq := c.sentCount.Add(1)
	if c.dropEveryN > 0 && seq > c.skipInitial && seq%c.dropEveryN == 0 {
		// Deterministically drop this datagram to simulate random WAN loss.
		return len(p), nil
	}
	if c.oneWayDelay <= 0 {
		return c.PacketConn.WriteTo(p, addr)
	}
	cp := append([]byte(nil), p...)
	c.wg.Add(1)
	time.AfterFunc(c.oneWayDelay, func() {
		defer c.wg.Done()
		if c.closed.Load() {
			return
		}
		_, _ = c.PacketConn.WriteTo(cp, addr)
	})
	return len(p), nil
}

func (c *lossyPacketConn) Close() error {
	c.closed.Store(true)
	err := c.PacketConn.Close()
	c.wg.Wait()
	return err
}

func runLossyWANTransfer(t *testing.T, cc string, payload []byte, oneWayDelay time.Duration, dropEveryN uint64) time.Duration {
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
	serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"cc-ab-test"}}
	clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"cc-ab-test"}}

	rawServerPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("server ListenPacket: %v", err)
	}
	serverPC := &lossyPacketConn{PacketConn: rawServerPC, oneWayDelay: oneWayDelay}
	serverTr := &quic.Transport{Conn: serverPC}
	defer func() {
		_ = serverTr.Close()
		_ = serverPC.Close()
	}()

	ln, err := serverTr.Listen(serverTLS, OptionsWithCongestionControl(cc))
	if err != nil {
		t.Fatalf("server Listen(%s): %v", cc, err)
	}
	defer ln.Close()

	rawClientPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("client ListenPacket: %v", err)
	}
	clientPC := &lossyPacketConn{
		PacketConn:  rawClientPC,
		oneWayDelay: oneWayDelay,
		dropEveryN:  dropEveryN,
		skipInitial: 12,
	}
	clientTr := &quic.Transport{Conn: clientPC}
	defer func() {
		_ = clientTr.Close()
		_ = clientPC.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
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
		got, err := io.ReadAll(stream)
		if err != nil {
			serverErr <- err
			return
		}
		if !bytes.Equal(got, payload) {
			serverErr <- io.ErrUnexpectedEOF
			return
		}
		sum := sha256.Sum256(got)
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

	conn, err := clientTr.Dial(ctx, rawServerPC.LocalAddr(), clientTLS, OptionsWithCongestionControl(cc))
	if err != nil {
		t.Fatalf("client Dial(%s): %v", cc, err)
	}
	defer conn.CloseWithError(0, "done")

	start := time.Now()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("OpenStreamSync(%s): %v", cc, err)
	}
	if _, err := stream.Write(payload); err != nil {
		t.Fatalf("stream.Write(%s): %v", cc, err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("stream.Close(%s): %v", cc, err)
	}
	gotHash, err := io.ReadAll(stream)
	close(clientDone)
	if err != nil {
		t.Fatalf("read hash(%s): %v", cc, err)
	}
	elapsed := time.Since(start)
	wantHash := sha256.Sum256(payload)
	if !bytes.Equal(gotHash, wantHash[:]) {
		t.Fatalf("SHA-256 mismatch for %s", cc)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server error(%s): %v", cc, err)
	}
	return elapsed
}

func TestCongestionControlLossyWANAB(t *testing.T) {
	payload := make([]byte, 512*1024) // 512 KiB
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	// 60ms RTT (30ms one-way) + ~2% periodic loss (1 in 50 datagrams).
	cubicDur := runLossyWANTransfer(t, "cubic", payload, 30*time.Millisecond, 50)
	bbrDur := runLossyWANTransfer(t, "bbr", payload, 30*time.Millisecond, 50)

	cubicMBps := float64(len(payload)) / (1024 * 1024) / cubicDur.Seconds()
	bbrMBps := float64(len(payload)) / (1024 * 1024) / bbrDur.Seconds()
	t.Logf("lossy-WAN A/B (512 KiB, 60ms RTT, 2%% loss): cubic=%s (%.2f MB/s) vs bbr=%s (%.2f MB/s)",
		cubicDur.Round(time.Millisecond), cubicMBps, bbrDur.Round(time.Millisecond), bbrMBps)
}
