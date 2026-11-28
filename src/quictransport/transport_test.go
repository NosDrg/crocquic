package quictransport

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/quic-go/quic-go/qlog"
	"github.com/schollz/croc/v11/src/benchmetrics"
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

func TestQUICConfigTracerAndFlowControlWindows(t *testing.T) {
	t.Setenv("CROC_BENCH_CSV", filepath.Join(t.TempDir(), "bench.csv"))
	benchmetrics.Reset("relay", 4)

	cfg := Options()
	if cfg.InitialStreamReceiveWindow != DefaultInitialStreamReceiveWindow {
		t.Fatalf("InitialStreamReceiveWindow = %d, want %d", cfg.InitialStreamReceiveWindow, DefaultInitialStreamReceiveWindow)
	}
	if cfg.MaxStreamReceiveWindow != DefaultMaxStreamReceiveWindow {
		t.Fatalf("MaxStreamReceiveWindow = %d, want %d", cfg.MaxStreamReceiveWindow, DefaultMaxStreamReceiveWindow)
	}
	if cfg.InitialConnectionReceiveWindow != DefaultInitialConnectionReceiveWindow {
		t.Fatalf("InitialConnectionReceiveWindow = %d, want %d", cfg.InitialConnectionReceiveWindow, DefaultInitialConnectionReceiveWindow)
	}
	if cfg.MaxConnectionReceiveWindow != DefaultMaxConnectionReceiveWindow {
		t.Fatalf("MaxConnectionReceiveWindow = %d, want %d", cfg.MaxConnectionReceiveWindow, DefaultMaxConnectionReceiveWindow)
	}
	if cfg.MaxIdleTimeout < 60*time.Second || cfg.KeepAlivePeriod <= 0 {
		t.Fatalf("unexpected idle/keepalive timeouts: maxIdle=%s keepAlive=%s", cfg.MaxIdleTimeout, cfg.KeepAlivePeriod)
	}
	if cfg.Tracer == nil {
		t.Fatal("expected quic.Config.Tracer to be wired")
	}

	trace := cfg.Tracer(context.Background(), true, qlog.ConnectionID{})
	if trace == nil {
		t.Fatal("expected non-nil qlogwriter.Trace when CROC_BENCH_CSV is set")
	}
	rec := trace.AddProducer()
	rec.RecordEvent(qlog.MetricsUpdated{
		SmoothedRTT:      45 * time.Millisecond,
		LatestRTT:        50 * time.Millisecond,
		CongestionWindow: 524288,
	})
	rec.RecordEvent(qlog.PacketLost{
		IsMTUProbePacket: false,
	})
	rec.RecordEvent(qlog.PacketLost{
		IsMTUProbePacket: true,
	})
	_ = rec.Close()

	if got := benchmetrics.Global.LastRTTUs.Load(); got != 45000 {
		t.Fatalf("LastRTTUs = %d, want 45000", got)
	}
	if got := benchmetrics.Global.MaxCWND.Load(); got != 524288 {
		t.Fatalf("MaxCWND = %d, want 524288", got)
	}
	if got := benchmetrics.Global.LostPackets.Load(); got != 1 {
		t.Fatalf("LostPackets = %d, want 1", got)
	}
	_ = os.Unsetenv("CROC_BENCH_CSV")
}
