package quictransport

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestTruncatedDNSCannotOpenStreamFallback(t *testing.T) {
	server, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := server.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			// Echo the question with QR+TC+RD+RA, requesting stream fallback.
			reply := append([]byte(nil), buf[:n]...)
			reply[2], reply[3] = 0x83, 0x80
			for i := 6; i < 12; i++ {
				reply[i] = 0
			}
			_, _ = server.WriteToUDP(reply, addr)
		}
	}()
	r := UDPResolverAt(server.LocalAddr().String())
	dial := r.Dial
	var denied atomic.Int32
	r.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if errors.Is(err, ErrUDPOnly) {
			denied.Add(1)
		}
		return conn, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, e = r.LookupIPAddr(ctx, "truncated.crocquic.invalid"); e == nil {
		t.Fatal("truncated DNS unexpectedly succeeded")
	}
	if denied.Load() == 0 {
		t.Fatal("resolver did not exercise stream-fallback rejection")
	}
}

func TestUDPAddressResolutionPreservesFamiliesAndZones(t *testing.T) {
	for _, tc := range []struct{ network, address, want string }{
		{"udp", "127.0.0.1:9009", "127.0.0.1:9009"},
		{"udp6", "[fe80::1%en0]:9009", "[fe80::1%en0]:9009"},
		{"udp", "localhost:9009", "127.0.0.1:9009"},
	} {
		a, e := ResolveUDPAddr(context.Background(), tc.network, tc.address)
		if e != nil || a.String() != tc.want {
			t.Fatalf("resolve %s: %v %v", tc.address, a, e)
		}
	}
	if _, e := ResolveUDPAddr(context.Background(), "tcp", "localhost:9009"); !errors.Is(e, ErrUDPOnly) {
		t.Fatalf("unexpected policy: %v", e)
	}
}
