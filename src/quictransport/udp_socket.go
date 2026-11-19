package quictransport

import (
	"context"
	"net"
	"strconv"
)

// Select an explicit datagram family. Go's generic wildcard "udp" path probes
// IPv4/IPv6 capabilities with unconnected stream sockets; these helpers avoid
// even those probes. Wildcard listeners still support dual-stack when the OS does.
func listenDatagram(ctx context.Context, a *net.UDPAddr) (net.PacketConn, error) {
	if a.IP.To4() != nil {
		return net.ListenUDP("udp4", a)
	}
	if a.IP != nil && !a.IP.IsUnspecified() {
		return net.ListenUDP("udp6", a)
	}
	lc := net.ListenConfig{Control: enableDualStack}
	p, err := lc.ListenPacket(ctx, "udp6", net.JoinHostPort("::", strconv.Itoa(a.Port)))
	if err == nil {
		return p, nil
	}
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: a.Port})
}

func dialDatagram(address *net.UDPAddr) (net.PacketConn, error) {
	if address.IP.To4() != nil {
		return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	}
	return net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6zero})
}
