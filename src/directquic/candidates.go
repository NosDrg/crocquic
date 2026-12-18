package directquic

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/schollz/croc/v11/src/utils"
)

// CandidateType classifies a direct P2P UDP candidate endpoint.
type CandidateType string

const (
	// CandidateHost is a locally bound interface address.
	CandidateHost CandidateType = "host"
	// CandidateSrflx is a server-reflexive (NAT-mapped external) address
	// observed by a self-hosted crocquic relay or optional STUN server.
	CandidateSrflx CandidateType = "srflx"

	maxExchangeCandidates = 64
)

// Candidate represents a prioritized direct P2P UDP endpoint exchanged over
// croc's PAKE-authenticated control channel.
type Candidate struct {
	Type     CandidateType `json:"type"`
	Addr     string        `json:"addr"`
	Priority int           `json:"priority"`
	Iface    string        `json:"iface,omitempty"`
}

// isDisallowedTunnelIP reports whether ip is a virtual tunnel IPv6 address
// (Teredo 2001:0::/32, 6to4 2002::/16, ISATAP *::0000:5efe:* / *::0200:5efe:*)
// or a non-routable IPv6 documentation/benchmark/discard/multicast/unspecified
// address that should never be selected for direct P2P QUIC.
func isDisallowedTunnelIP(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if ip.To4() != nil {
		return false
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return true
	}
	// Teredo (RFC 4380): 2001:0000::/32
	if ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x00 && ip16[3] == 0x00 {
		return true
	}
	// 6to4 (RFC 3056): 2002::/16
	if ip16[0] == 0x20 && ip16[1] == 0x02 {
		return true
	}
	// ISATAP (RFC 5214): embedded 0000:5efe or 0200:5efe (or U/G variants) in IID.
	if (ip16[8]&^0x03) == 0x00 && ip16[9] == 0x00 && ip16[10] == 0x5e && ip16[11] == 0xfe {
		return true
	}
	// IPv6 Documentation (RFC 3849): 2001:db8::/32
	if ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x0d && ip16[3] == 0xb8 {
		return true
	}
	// IPv6 Benchmarking (RFC 5180): 2001:2::/48
	if ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x00 && ip16[3] == 0x02 && ip16[4] == 0x00 && ip16[5] == 0x00 {
		return true
	}
	// IPv6 Discard-Only (RFC 6666): 100::/64
	if ip16[0] == 0x01 && ip16[1] == 0x00 && ip16[2] == 0x00 && ip16[3] == 0x00 &&
		ip16[4] == 0x00 && ip16[5] == 0x00 && ip16[6] == 0x00 && ip16[7] == 0x00 {
		return true
	}
	return false
}

// isDisallowedTunnelInterface reports whether a network interface name belongs
// to a known virtual IPv6 transition tunnel adapter (Teredo, ISATAP, 6to4).
func isDisallowedTunnelInterface(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	return strings.Contains(lower, "teredo") ||
		strings.Contains(lower, "isatap") ||
		strings.Contains(lower, "6to4") ||
		strings.Contains(lower, "ip6tnl") ||
		lower == "sit0"
}

// isPrivateIPv4 reports whether ip is an RFC 1918 private IPv4 LAN address.
func isPrivateIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	return ip4[0] == 10 ||
		(ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31) ||
		(ip4[0] == 192 && ip4[1] == 168)
}

// candidatePriority maps interface rank and candidate type into a deterministic
// priority score (higher value = preferred candidate, matching ICE convention).
func candidatePriority(cType CandidateType, rank int, isV4 bool) int {
	v4Bonus := 0
	if isV4 {
		v4Bonus = 10
	}
	if cType == CandidateSrflx {
		// Rank srflx right below physical LAN IPv4 (Ethernet/Wi-Fi) and above
		// generic/VPN/bridge/link-local addresses so LAN stays fastest while
		// WAN punching immediately tries reflexive endpoints.
		return 750 + v4Bonus
	}
	switch rank {
	case utils.RankPhysicalEthernetIPv4:
		return 1000 + v4Bonus
	case utils.RankPhysicalWiFiIPv4:
		return 900 + v4Bonus
	case utils.RankOtherRoutable:
		return 600 + v4Bonus
	case utils.RankOverlayVPN:
		return 400 + v4Bonus
	case utils.RankVirtualBridge:
		return 200 + v4Bonus
	default:
		return 100 + v4Bonus
	}
}

// GatherCandidates merges prioritized local host candidates and relay/STUN
// reflexive (srflx) IP:Port candidates into a deduplicated, deterministically
// sorted slice suitable for encrypted signaling exchange.
func GatherCandidates(localCandidates []utils.LocalAddressCandidate, localPort int, reflexiveAddrs []string, includeLoopback bool) []Candidate {
	byAddr := make(map[string]Candidate, len(localCandidates)+len(reflexiveAddrs))

	addCandidate := func(c Candidate) {
		if existing, exists := byAddr[c.Addr]; exists {
			// Keep the higher-priority candidate (or host over srflx on tie).
			if c.Priority > existing.Priority || (c.Priority == existing.Priority && c.Type == CandidateHost && existing.Type != CandidateHost) {
				byAddr[c.Addr] = c
			}
			return
		}
		byAddr[c.Addr] = c
	}

	if localPort >= 1 && localPort <= 65535 {
		for _, lc := range localCandidates {
			if !lc.Addr.IsValid() || isDisallowedTunnelInterface(lc.Interface) {
				continue
			}
			a := lc.Addr.Unmap()
			if a.IsUnspecified() || a.IsMulticast() || isDisallowedTunnelIP(net.IP(a.AsSlice())) {
				continue
			}
			if a.IsLoopback() && !includeLoopback {
				continue
			}
			rank := utils.RankLocalAddress(lc.Interface, a)
			hp := net.JoinHostPort(a.String(), strconv.Itoa(localPort))
			prio := candidatePriority(CandidateHost, rank, a.Is4())
			if a.Is4() && a.IsPrivate() && prio < 800 {
				// Ensure private IPv4 LAN addresses rank above generic Global IPv6
				// even when the interface name is unrecognized.
				prio += 150
			}
			addCandidate(Candidate{
				Type:     CandidateHost,
				Addr:     hp,
				Priority: prio,
				Iface:    lc.Interface,
			})
		}
	}

	for _, raw := range reflexiveAddrs {
		host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			continue
		}
		a, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if err != nil {
			continue
		}
		a = a.Unmap()
		if a.IsUnspecified() || a.IsMulticast() || utils.IsLinkLocalIPv6(a) || isDisallowedTunnelIP(net.IP(a.AsSlice())) {
			continue
		}
		if a.IsLoopback() && !includeLoopback {
			continue
		}
		hp := net.JoinHostPort(a.String(), strconv.Itoa(port))
		addCandidate(Candidate{
			Type:     CandidateSrflx,
			Addr:     hp,
			Priority: candidatePriority(CandidateSrflx, utils.RankOtherRoutable, a.Is4()),
		})
	}

	out := make([]Candidate, 0, len(byAddr))
	for _, c := range byAddr {
		out = append(out, c)
	}
	slices.SortStableFunc(out, func(a, b Candidate) int {
		if a.Priority != b.Priority {
			if a.Priority > b.Priority {
				return -1
			}
			return 1
		}
		if a.Type != b.Type {
			if a.Type == CandidateHost {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Addr, b.Addr)
	})
	if len(out) > maxExchangeCandidates {
		out = out[:maxExchangeCandidates]
	}
	return out
}

// ValidateCandidates verifies that every candidate received from a peer has a
// valid type and syntactically valid non-unspecified UDP IP:Port endpoint.
func ValidateCandidates(candidates []Candidate) error {
	if len(candidates) > maxExchangeCandidates {
		return fmt.Errorf("too many direct candidates: %d > %d", len(candidates), maxExchangeCandidates)
	}
	for _, c := range candidates {
		if c.Type != CandidateHost && c.Type != CandidateSrflx {
			return fmt.Errorf("unsupported direct candidate type %q", c.Type)
		}
		host, portStr, err := net.SplitHostPort(c.Addr)
		if err != nil {
			return fmt.Errorf("invalid direct candidate addr %q: %w", c.Addr, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid direct candidate port in %q", c.Addr)
		}
		a, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if err != nil {
			return fmt.Errorf("invalid direct candidate IP in %q: %w", c.Addr, err)
		}
		a = a.Unmap()
		if a.IsUnspecified() || a.IsMulticast() {
			return errors.New("non-routable direct candidate IP")
		}
	}
	return nil
}
