package directquic

import (
	"context"
	"net"

	"github.com/pion/transport/v5"
	"github.com/schollz/croc/v11/src/quictransport"
)

// udpOnlyNet seals every socket/resolver entry point of the ICE dependency.
// Interface enumeration can come from the OS or a virtual network in tests.
type udpOnlyNet struct{ transport.Net }

var _ transport.Net = (*udpOnlyNet)(nil)

func (n *udpOnlyNet) ListenPacket(network, address string) (net.PacketConn, error) {
	a, err := quictransport.ResolveUDPAddr(context.Background(), network, address)
	if err != nil {
		return nil, err
	}
	family, err := quictransport.UDPFamily(network, a.IP)
	if err != nil {
		return nil, err
	}
	return n.Net.ListenPacket(family, a.String())
}

func (n *udpOnlyNet) ListenUDP(network string, a *net.UDPAddr) (transport.UDPConn, error) {
	if a == nil {
		a = &net.UDPAddr{}
	}
	family, err := quictransport.UDPFamily(network, a.IP)
	if err != nil {
		return nil, err
	}
	return n.Net.ListenUDP(family, a)
}

func (n *udpOnlyNet) Dial(network, address string) (net.Conn, error) {
	a, err := n.ResolveUDPAddr(network, address)
	if err != nil {
		return nil, err
	}
	return n.DialUDP(network, nil, a)
}

func (n *udpOnlyNet) DialUDP(network string, local, remote *net.UDPAddr) (transport.UDPConn, error) {
	if remote == nil {
		return nil, quictransport.ErrUDPOnly
	}
	family, err := quictransport.UDPFamily(network, remote.IP)
	if err != nil {
		return nil, err
	}
	return n.Net.DialUDP(family, local, remote)
}

func (n *udpOnlyNet) ResolveUDPAddr(network, address string) (*net.UDPAddr, error) {
	return quictransport.ResolveUDPAddr(context.Background(), network, address)
}

func (n *udpOnlyNet) ResolveIPAddr(network, address string) (*net.IPAddr, error) {
	var family string
	switch network {
	case "ip":
		family = "udp"
	case "ip4":
		family = "udp4"
	case "ip6":
		family = "udp6"
	default:
		return nil, quictransport.ErrUDPOnly
	}
	a, err := n.ResolveUDPAddr(family, net.JoinHostPort(address, "0"))
	if err != nil {
		return nil, err
	}
	return &net.IPAddr{IP: a.IP, Zone: a.Zone}, nil
}

// These methods satisfy the dependency interface while denying stream access.
func (*udpOnlyNet) ResolveTCPAddr(string, string) (*net.TCPAddr, error) {
	return nil, quictransport.ErrUDPOnly
}
func (*udpOnlyNet) DialTCP(string, *net.TCPAddr, *net.TCPAddr) (transport.TCPConn, error) {
	return nil, quictransport.ErrUDPOnly
}
func (*udpOnlyNet) ListenTCP(string, *net.TCPAddr) (transport.TCPListener, error) {
	return nil, quictransport.ErrUDPOnly
}

func (n *udpOnlyNet) CreateDialer(d *net.Dialer) transport.Dialer {
	if d == nil {
		d = &net.Dialer{}
	}
	return udpOnlyDialer{n: n, config: d}
}

type udpOnlyDialer struct {
	n      *udpOnlyNet
	config *net.Dialer
}

func (d udpOnlyDialer) Dial(network, address string) (net.Conn, error) {
	a, err := d.n.ResolveUDPAddr(network, address)
	if err != nil {
		return nil, err
	}
	family, err := quictransport.UDPFamily(network, a.IP)
	if err != nil {
		return nil, err
	}
	return d.n.Net.CreateDialer(d.config).Dial(family, a.String())
}

func (n *udpOnlyNet) CreateListenConfig(c *net.ListenConfig) transport.ListenConfig {
	if c == nil {
		c = &net.ListenConfig{}
	}
	return udpOnlyListenConfig{n: n, config: c}
}

type udpOnlyListenConfig struct {
	n      *udpOnlyNet
	config *net.ListenConfig
}

func (udpOnlyListenConfig) Listen(context.Context, string, string) (net.Listener, error) {
	return nil, quictransport.ErrUDPOnly
}
func (c udpOnlyListenConfig) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	a, err := quictransport.ResolveUDPAddr(ctx, network, address)
	if err != nil {
		return nil, err
	}
	family, err := quictransport.UDPFamily(network, a.IP)
	if err != nil {
		return nil, err
	}
	return c.n.Net.CreateListenConfig(c.config).ListenPacket(ctx, family, a.String())
}
