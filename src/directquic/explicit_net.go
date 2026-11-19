package directquic

import (
	"fmt"
	"net"

	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/stdnet"
)

// explicitNet uses normal OS UDP sockets, but enumerates only the IP explicitly
// supplied by the caller. This also supports containers without netlink access.
type explicitNet struct {
	*stdnet.Net
	iface *transport.Interface
}

func newExplicitNet(address string) (*explicitNet, error) {
	ip := net.ParseIP(address)
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
		return nil, fmt.Errorf("CROC_QUIC_BIND_IP must be a concrete local IP")
	}
	bits := 128
	if ip.To4() != nil {
		bits = 32
	}
	flags := net.FlagUp | net.FlagRunning
	if ip.IsLoopback() {
		flags |= net.FlagLoopback
	}
	i := transport.NewInterface(net.Interface{Index: 1, MTU: 1500, Name: "croc-explicit", Flags: flags})
	i.AddAddress(&net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	return &explicitNet{Net: &stdnet.Net{}, iface: i}, nil
}
func (n *explicitNet) Interfaces() ([]*transport.Interface, error) {
	return []*transport.Interface{n.iface}, nil
}
func (n *explicitNet) InterfaceByIndex(index int) (*transport.Interface, error) {
	if index == 1 {
		return n.iface, nil
	}
	return nil, transport.ErrInterfaceNotFound
}
func (n *explicitNet) InterfaceByName(name string) (*transport.Interface, error) {
	if name == n.iface.Name {
		return n.iface, nil
	}
	return nil, transport.ErrInterfaceNotFound
}
func (n *explicitNet) UpdateInterfaces() error { return nil }
