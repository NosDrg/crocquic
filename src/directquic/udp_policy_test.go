package directquic

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/schollz/croc/v11/src/quictransport"
)

func TestICEDeniesAllStreamEntryPointsBeforeDelegation(t *testing.T) {
	// A nil delegate panics if any forbidden request escapes the policy.
	n := &udpOnlyNet{}
	tests := map[string]func() error{
		"dial":                      func() error { _, e := n.Dial("tcp", "127.0.0.1:1"); return e },
		"dial4":                     func() error { _, e := n.Dial("tcp4", "127.0.0.1:1"); return e },
		"dial6":                     func() error { _, e := n.Dial("tcp6", "[::1]:1"); return e },
		"unix":                      func() error { _, e := n.Dial("unix", "/tmp/forbidden"); return e },
		"dial-typed":                func() error { _, e := n.DialTCP("tcp", nil, nil); return e },
		"listen-typed":              func() error { _, e := n.ListenTCP("tcp", nil); return e },
		"resolve-typed":             func() error { _, e := n.ResolveTCPAddr("tcp", "127.0.0.1:1"); return e },
		"listen-packet":             func() error { _, e := n.ListenPacket("tcp", "127.0.0.1:0"); return e },
		"listen-udp-wrong-network":  func() error { _, e := n.ListenUDP("tcp", nil); return e },
		"dial-udp-wrong-network":    func() error { _, e := n.DialUDP("tcp", nil, &net.UDPAddr{}); return e },
		"resolve-udp-wrong-network": func() error { _, e := n.ResolveUDPAddr("tcp", "localhost:1"); return e },
		"resolve-ip-wrong-network":  func() error { _, e := n.ResolveIPAddr("tcp", "localhost"); return e },
		"created-dialer":            func() error { _, e := n.CreateDialer(nil).Dial("tcp", "localhost:1"); return e },
		"created-listener": func() error {
			_, e := n.CreateListenConfig(nil).Listen(context.Background(), "tcp", "localhost:0")
			return e
		},
		"created-packet-listener": func() error {
			_, e := n.CreateListenConfig(nil).ListenPacket(context.Background(), "tcp", "localhost:0")
			return e
		},
	}
	for name, fn := range tests {
		t.Run(name, func(t *testing.T) {
			if e := fn(); !errors.Is(e, quictransport.ErrUDPOnly) {
				t.Fatalf("policy returned %v", e)
			}
		})
	}
}

func TestICEPolicyStillTransfersDatagrams(t *testing.T) {
	base, e := newExplicitNet("127.0.0.1")
	if e != nil {
		t.Fatal(e)
	}
	n := &udpOnlyNet{Net: base}
	listener, e := n.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	_ = listener.SetReadDeadline(time.Now().Add(2 * time.Second))
	client, e := n.Dial("udp", listener.LocalAddr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	if _, e = client.Write([]byte("quic-policy-datagram")); e != nil {
		t.Fatal(e)
	}
	buf := make([]byte, 128)
	nread, _, e := listener.ReadFrom(buf)
	if e != nil || string(buf[:nread]) != "quic-policy-datagram" {
		t.Fatalf("datagram did not arrive: %q %v", buf[:nread], e)
	}
}
