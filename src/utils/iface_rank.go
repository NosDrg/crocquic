package utils

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// Local address priority ranks (lower rank = higher priority).
const (
	RankPhysicalEthernetIPv4 = 1
	RankPhysicalWiFiIPv4     = 2
	RankOtherRoutable        = 3
	RankOverlayVPN           = 4
	RankVirtualBridge        = 5
	RankIPv6LinkLocal        = 6
)

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
	rfc1918A    = netip.MustParsePrefix("10.0.0.0/8")
	rfc1918B    = netip.MustParsePrefix("172.16.0.0/12")
	rfc1918C    = netip.MustParsePrefix("192.168.0.0/16")
)

// LocalAddressCandidate pairs a network interface name with one of its IP
// addresses for deterministic candidate ranking.
type LocalAddressCandidate struct {
	Interface string
	Addr      netip.Addr
}

// IsRFC1918IPv4 reports whether addr is a private IPv4 address (10/8, 172.16/12, 192.168/16).
func IsRFC1918IPv4(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	a := addr.Unmap()
	return a.Is4() && (rfc1918A.Contains(a) || rfc1918B.Contains(a) || rfc1918C.Contains(a))
}

// IsCGNATIPv4 reports whether addr falls in 100.64.0.0/10 (used by Tailscale and CGNAT VPNs).
func IsCGNATIPv4(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	a := addr.Unmap()
	return a.Is4() && cgnatPrefix.Contains(a)
}

// IsLinkLocalIPv6 reports whether addr is in fe80::/10.
func IsLinkLocalIPv6(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	a := addr.Unmap()
	return a.Is6() && a.IsLinkLocalUnicast()
}

// IsDisallowedTunnelIP reports whether addr is a virtual IPv6 transition tunnel
// address (Teredo 2001:0::/32, 6to4 2002::/16, ISATAP *::0000:5efe:* /
// *::0200:5efe:*) or an unspecified/multicast address unsuitable for LAN discovery.
func IsDisallowedTunnelIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	a := addr.Unmap()
	if a.IsUnspecified() || a.IsMulticast() {
		return true
	}
	if !a.Is6() {
		return false
	}
	b := a.As16()
	// Teredo (RFC 4380): 2001:0000::/32
	if b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00 {
		return true
	}
	// 6to4 (RFC 3056): 2002::/16
	if b[0] == 0x20 && b[1] == 0x02 {
		return true
	}
	// ISATAP (RFC 5214): embedded 0000:5efe or 0200:5efe (or U/G variants) in IID.
	if (b[8]&^0x03) == 0x00 && b[9] == 0x00 && b[10] == 0x5e && b[11] == 0xfe {
		return true
	}
	return false
}

// IsDisallowedTunnelInterfaceName reports whether ifaceName belongs to a known
// virtual IPv6 transition tunnel adapter (Teredo, ISATAP, 6to4, ip6tnl, sit0).
func IsDisallowedTunnelInterfaceName(ifaceName string) bool {
	lower := strings.ToLower(strings.TrimSpace(ifaceName))
	if lower == "" {
		return false
	}
	return strings.Contains(lower, "teredo") ||
		strings.Contains(lower, "isatap") ||
		strings.Contains(lower, "6to4") ||
		strings.Contains(lower, "ip6tnl") ||
		lower == "sit0"
}

// IsVPNInterfaceName reports whether ifaceName matches common overlay or VPN
// adapters across Linux, macOS, and Windows.
func IsVPNInterfaceName(ifaceName string) bool {
	lower := strings.ToLower(strings.TrimSpace(ifaceName))
	if lower == "" {
		return false
	}
	for _, token := range []string{
		"tailscale", "wireguard", "zerotier", "nord", "mullvad", "proton", "openvpn", "vpn", "utun", "wintun", "warp",
	} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	for _, prefix := range []string{"ts", "wg", "tun", "zt"} {
		if hasShortPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// IsVirtualBridgeInterfaceName reports whether ifaceName matches common
// container, hypervisor, or virtual bridge adapters.
func IsVirtualBridgeInterfaceName(ifaceName string) bool {
	lower := strings.ToLower(strings.TrimSpace(ifaceName))
	if lower == "" {
		return false
	}
	for _, token := range []string{
		"docker", "br-", "veth", "virbr", "vethernet", "wsl", "hyper-v",
		"vmware", "vmnet", "virtualbox", "vbox", "podman", "cni", "flannel", "kube",
	} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return lower == "lo" || strings.HasPrefix(lower, "loopback")
}

func isWiFiInterfaceName(ifaceName string) bool {
	lower := strings.ToLower(strings.TrimSpace(ifaceName))
	if lower == "" {
		return false
	}
	for _, token := range []string{"wi-fi", "wifi", "wireless", "airport"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	for _, prefix := range []string{"wlan", "wlp", "wlo", "wls"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func isEthernetInterfaceName(ifaceName string) bool {
	lower := strings.ToLower(strings.TrimSpace(ifaceName))
	if lower == "" {
		return false
	}
	for _, token := range []string{"ethernet", "local area connection"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	for _, prefix := range []string{"eth", "enp", "eno", "ens", "em", "lan"} {
		if hasShortPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// hasShortPrefix matches short interface prefixes like "wg0", "ts-0", "eth0",
// "tun1", or exact "ts" without matching unrelated English words.
func hasShortPrefix(lower, prefix string) bool {
	if !strings.HasPrefix(lower, prefix) {
		return false
	}
	if len(lower) == len(prefix) {
		return true
	}
	next := lower[len(prefix)]
	return (next >= '0' && next <= '9') || next == '-' || next == '_' || next == ' '
}

// RankLocalAddress assigns a deterministic priority rank (1..6, lower is
// better) to an (interfaceName, addr) candidate.
func RankLocalAddress(ifaceName string, addr netip.Addr) int {
	if !addr.IsValid() {
		return RankIPv6LinkLocal
	}
	a := addr.Unmap()

	// Rank 6: IPv6 link-local (fe80::/10) is always the lowest-priority fallback.
	if IsLinkLocalIPv6(a) {
		return RankIPv6LinkLocal
	}

	// Rank 5: Virtual/container bridges are deprioritized below physical and VPN links.
	if IsVirtualBridgeInterfaceName(ifaceName) {
		return RankVirtualBridge
	}

	// Rank 4: Overlay/VPN interfaces or CGNAT (100.64.0.0/10, e.g., Tailscale).
	if IsCGNATIPv4(a) || IsVPNInterfaceName(ifaceName) {
		return RankOverlayVPN
	}

	// Rank 1 & 2: Physical Ethernet and Wi-Fi with RFC 1918 private IPv4.
	if IsRFC1918IPv4(a) {
		if isEthernetInterfaceName(ifaceName) {
			return RankPhysicalEthernetIPv4
		}
		if isWiFiInterfaceName(ifaceName) {
			return RankPhysicalWiFiIPv4
		}
		return RankOtherRoutable
	}

	// Rank 3: Other non-virtual routable IPv4 or global/ULA IPv6.
	return RankOtherRoutable
}

// SortLocalAddressCandidates sorts candidates in deterministic priority order:
// lower rank first, IPv4 before IPv6 within the same rank, then by interface
// name and canonical address string.
func SortLocalAddressCandidates(candidates []LocalAddressCandidate) {
	slices.SortStableFunc(candidates, func(a, b LocalAddressCandidate) int {
		ra := RankLocalAddress(a.Interface, a.Addr)
		rb := RankLocalAddress(b.Interface, b.Addr)
		if ra != rb {
			if ra < rb {
				return -1
			}
			return 1
		}
		a4 := a.Addr.Unmap().Is4()
		b4 := b.Addr.Unmap().Is4()
		if a4 != b4 {
			if a4 {
				return -1
			}
			return 1
		}
		if cmp := strings.Compare(strings.ToLower(a.Interface), strings.ToLower(b.Interface)); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.Addr.String(), b.Addr.String())
	})
}

// ResolveInterfaceByName finds a network interface matching pattern (exact
// case-insensitive match first, then case-insensitive substring match).
// Returns a clear error listing available interfaces if none match.
func ResolveInterfaceByName(pattern string, ifaces []net.Interface) (net.Interface, error) {
	needle := strings.ToLower(strings.TrimSpace(pattern))
	if needle == "" {
		return net.Interface{}, fmt.Errorf("network interface name cannot be empty")
	}
	var names []string
	var substringMatch *net.Interface
	for i := range ifaces {
		iface := ifaces[i]
		names = append(names, iface.Name)
		lower := strings.ToLower(iface.Name)
		if lower == needle {
			return iface, nil
		}
		if substringMatch == nil && strings.Contains(lower, needle) {
			copyIface := iface
			substringMatch = &copyIface
		}
	}
	if substringMatch != nil {
		return *substringMatch, nil
	}
	slices.Sort(names)
	if len(names) == 0 {
		return net.Interface{}, fmt.Errorf("network interface %q not found (no network interfaces available)", pattern)
	}
	return net.Interface{}, fmt.Errorf("network interface %q not found; available interfaces: %s", pattern, strings.Join(names, ", "))
}

// ValidateInterfaceName verifies that pattern matches an existing system
// network interface and returns the resolved interface.
func ValidateInterfaceName(pattern string) (net.Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return net.Interface{}, fmt.Errorf("list network interfaces: %w", err)
	}
	return ResolveInterfaceByName(pattern, ifaces)
}

// GetPrioritizedLocalIPs enumerates local non-loopback routable IPs sorted by
// interface priority. When ifaceFilter is non-empty, only addresses belonging
// to the matching interface are returned.
func GetPrioritizedLocalIPs(ifaceFilter string) ([]string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		if ifaceFilter != "" {
			return nil, fmt.Errorf("list network interfaces: %w", err)
		}
		if ip := LocalIP(); ip != "" {
			return []string{ip}, nil
		}
		return nil, err
	}

	var selected []net.Interface
	if strings.TrimSpace(ifaceFilter) != "" {
		matched, matchErr := ResolveInterfaceByName(ifaceFilter, ifaces)
		if matchErr != nil {
			return nil, matchErr
		}
		selected = []net.Interface{matched}
	} else {
		selected = ifaces
	}

	var candidates []LocalAddressCandidate
	for _, iface := range selected {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if IsDisallowedTunnelInterfaceName(iface.Name) {
			continue
		}
		addrs, addrErr := iface.Addrs()
		if addrErr != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP == nil || ipnet.IP.IsLoopback() {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipnet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			// Skip IPv6 link-local addresses in GetLocalIPs (they require receiver zone)
			// and virtual tunnel IPv6 prefixes (Teredo, 6to4, ISATAP).
			if IsLinkLocalIPv6(addr) || IsDisallowedTunnelIP(addr) {
				continue
			}
			candidates = append(candidates, LocalAddressCandidate{
				Interface: iface.Name,
				Addr:      addr,
			})
		}
	}

	SortLocalAddressCandidates(candidates)
	ips := make([]string, 0, len(candidates))
	seen := make(map[string]struct{}, len(candidates))
	for _, c := range candidates {
		s := c.Addr.String()
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		ips = append(ips, s)
	}
	return ips, nil
}
