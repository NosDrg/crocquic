package quictransport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// UDPResolver preserves the host DNS settings and hosts file, but explicitly
// rejects a resolver attempt to open a stream socket (e.g. DNS truncation).
// Application transfers, discovery, STUN, and name resolution remain UDP-only.
func UDPResolver() *net.Resolver {
	return UDPResolverAt("")
}

var ErrUDPOnly = errors.New("crocquic permits UDP networking only")

// UDPFamily validates the protocol before any resolver or socket is invoked.
// An explicit address family avoids generic wildcard capability probes.
func UDPFamily(network string, ip net.IP) (string, error) {
	switch network {
	case "udp4":
		if ip != nil && ip.To4() == nil {
			return "", ErrUDPOnly
		}
		return "udp4", nil
	case "udp6":
		if ip != nil && ip.To4() != nil {
			return "", ErrUDPOnly
		}
		return "udp6", nil
	case "udp":
		if ip != nil && ip.To4() == nil {
			return "udp6", nil
		}
		return "udp4", nil
	default:
		return "", ErrUDPOnly
	}
}

// UDPResolverAt optionally uses a numeric DNS endpoint. Stream fallback is
// refused before delegation, including when a DNS reply is truncated.
func UDPResolverAt(server string) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		if _, err := UDPFamily(network, nil); err != nil {
			return nil, err
		}
		if server != "" {
			address = server
		}
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return nil, errors.New("DNS endpoint must contain a numeric IP address")
		}
		family, err := UDPFamily(network, net.IP(ip.AsSlice()))
		if err != nil {
			return nil, err
		}
		return (&net.Dialer{}).DialContext(ctx, family, address)
	}}
}

// ResolveUDPAddr never delegates hostname lookups to an unrestricted resolver.
func ResolveUDPAddr(ctx context.Context, network, address string) (*net.UDPAddr, error) {
	if _, err := UDPFamily(network, nil); err != nil {
		return nil, err
	}
	host, rawPort, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil || port < 0 || port > 65535 {
		return nil, errors.New("invalid UDP port")
	}
	if host == "" {
		return &net.UDPAddr{Port: port}, nil
	}
	if literal, e := netip.ParseAddr(host); e == nil {
		ip := net.IP(literal.AsSlice())
		if _, err := UDPFamily(network, ip); err != nil {
			return nil, err
		}
		return &net.UDPAddr{IP: ip, Port: port, Zone: literal.Zone()}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := UDPResolver().LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	// Preserve ResolveUDPAddr's preference for IPv4 when both families exist.
	if network == "udp" {
		for _, ip := range ips {
			if ip.IP.To4() != nil {
				return &net.UDPAddr{IP: ip.IP, Port: port}, nil
			}
		}
	}
	for _, ip := range ips {
		if _, err := UDPFamily(network, ip.IP); err == nil {
			return &net.UDPAddr{IP: ip.IP, Port: port, Zone: ip.Zone}, nil
		}
	}
	return nil, fmt.Errorf("no usable UDP address for %s", host)
}
