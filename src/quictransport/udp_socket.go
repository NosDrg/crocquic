package quictransport

import (
	"context"
	"net"
	"strconv"

	"github.com/schollz/croc/v11/src/benchmetrics"
)

// Select an explicit datagram family. Go's generic wildcard "udp" path probes
// IPv4/IPv6 capabilities with unconnected stream sockets; these helpers avoid
// even those probes. Wildcard listeners still support dual-stack when the OS does.
func listenDatagram(ctx context.Context, a *net.UDPAddr) (net.PacketConn, error) {
	var (
		p   net.PacketConn
		err error
	)
	if a.IP.To4() != nil {
		p, err = net.ListenUDP("udp4", a)
	} else if a.IP != nil && !a.IP.IsUnspecified() {
		p, err = net.ListenUDP("udp6", a)
	} else {
		if a.Port > 0 {
			probe, probeErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: a.Port})
			if probeErr != nil {
				return nil, probeErr
			}
			_ = probe.Close()
		}
		lc := net.ListenConfig{Control: enableDualStack}
		p, err = lc.ListenPacket(ctx, "udp6", net.JoinHostPort("::", strconv.Itoa(a.Port)))
		if err != nil {
			p, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: a.Port})
		}
	}
	if err != nil {
		return nil, err
	}
	// Wrap the listener PacketConn to meter wire UDP traffic
	return benchmetrics.WrapPacketConn(p), nil
}

func dialDatagram(address *net.UDPAddr) (net.PacketConn, error) {
	var (
		p   net.PacketConn
		err error
	)
	if address.IP.To4() != nil {
		p, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	} else {
		p, err = net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6zero})
	}
	if err != nil {
		return nil, err
	}
	// Wrap the outbound PacketConn to meter wire UDP traffic
	return benchmetrics.WrapPacketConn(p), nil
}
