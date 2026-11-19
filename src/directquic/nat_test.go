package directquic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5/vnet"
)

// This is an explicit user-space NAT simulation, not a claim of testing two
// physical Internet networks. Real ICE, STUN, TLS and QUIC implementations run.
func TestQUICAcrossTwoSimulatedNATs(t *testing.T) {
	for _, filter := range []vnet.EndpointDependencyType{vnet.EndpointIndependent, vnet.EndpointAddrPortDependent} {
		t.Run(fmt.Sprint("filter-", filter), func(t *testing.T) {
			factory := logging.NewDefaultLoggerFactory()
			wan, e := vnet.NewRouter(&vnet.RouterConfig{CIDR: "0.0.0.0/0", LoggerFactory: factory})
			if e != nil {
				t.Fatal(e)
			}
			stunNet, e := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{"198.51.100.1"}})
			if e != nil {
				t.Fatal(e)
			}
			if e = wan.AddNet(stunNet); e != nil {
				t.Fatal(e)
			}
			nets := make([]*vnet.Net, 2)
			for i := 0; i < 2; i++ {
				lan, e := vnet.NewRouter(&vnet.RouterConfig{CIDR: fmt.Sprintf("192.168.%d.0/24", i), StaticIPs: []string{fmt.Sprintf("198.51.100.%d", 10+i)}, NATType: &vnet.NATType{MappingBehavior: vnet.EndpointIndependent, FilteringBehavior: filter}, LoggerFactory: factory})
				if e != nil {
					t.Fatal(e)
				}
				n, e := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{fmt.Sprintf("192.168.%d.10", i)}})
				if e != nil {
					t.Fatal(e)
				}
				if e = lan.AddNet(n); e != nil {
					t.Fatal(e)
				}
				if e = wan.AddRouter(lan); e != nil {
					t.Fatal(e)
				}
				nets[i] = n
			}
			if e = wan.Start(); e != nil {
				t.Fatal(e)
			}
			defer wan.Stop()
			socket, e := stunNet.ListenPacket("udp4", "198.51.100.1:3478")
			if e != nil {
				t.Fatal(e)
			}
			defer socket.Close()
			go func() {
				buf := make([]byte, 2048)
				for {
					n, addr, e := socket.ReadFrom(buf)
					if e != nil {
						return
					}
					m := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
					if e = m.Decode(); e != nil || m.Type != stun.BindingRequest {
						continue
					}
					ip, port := addr.(*net.UDPAddr).IP, addr.(*net.UDPAddr).Port
					reply, e := stun.Build(stun.NewTransactionIDSetter(m.TransactionID), stun.BindingSuccess, stun.XORMappedAddress{IP: ip, Port: port}, stun.Fingerprint)
					if e == nil {
						_, _ = socket.WriteTo(reply.Raw, addr)
					}
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			key := bytes.Repeat([]byte{19}, 32)
			l, e := Listen(ctx, key, Config{Streams: 2, STUN: "stun:198.51.100.1:3478", Network: nets[0]})
			if e != nil {
				t.Fatal(e)
			}
			defer l.Close()
			type result struct {
				b *Bundle
				e error
			}
			ch := make(chan result, 1)
			go func() {
				b, e := Dial(ctx, key, l.Offer(), Config{Streams: 2, STUN: "stun:198.51.100.1:3478", Network: nets[1]}, l.Answer)
				ch <- result{b, e}
			}()
			a, e := l.Accept(ctx)
			if e != nil {
				t.Fatal(e)
			}
			defer a.Close()
			r := <-ch
			if r.e != nil {
				t.Fatal(r.e)
			}
			defer r.b.Close()
			payload := bytes.Repeat([]byte("NAT-QUIC"), 20000)
			done := make(chan error, 1)
			go func() { _, e := a.Connections[0].Write(payload); done <- e }()
			got := make([]byte, len(payload))
			if _, e = io.ReadFull(r.b.Connections[0], got); e != nil {
				t.Fatal(e)
			}
			if e = <-done; e != nil {
				t.Fatal(e)
			}
			if !bytes.Equal(payload, got) {
				t.Fatal("corrupt payload")
			}
			if host, _, _ := net.SplitHostPort(a.conn.RemoteAddr().String()); host != "198.51.100.11" {
				t.Fatalf("expected reflexive NAT endpoint, got %s", host)
			}
			t.Logf("SIMULATED NAT: filtering=%v remote=%s bytes=%d sha256=%x", filter, a.conn.RemoteAddr(), len(got), sha256.Sum256(got))
		})
	}
}
