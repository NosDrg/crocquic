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
			if !lc.Addr.IsValid() {
				continue
			}
			a := lc.Addr.Unmap()
			if a.IsUnspecified() || a.IsMulticast() {
				continue
			}
			if a.IsLoopback() && !includeLoopback {
				continue
			}
			rank := utils.RankLocalAddress(lc.Interface, a)
			hp := net.JoinHostPort(a.String(), strconv.Itoa(localPort))
			addCandidate(Candidate{
				Type:     CandidateHost,
				Addr:     hp,
				Priority: candidatePriority(CandidateHost, rank, a.Is4()),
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
		if a.IsUnspecified() || a.IsMulticast() || utils.IsLinkLocalIPv6(a) {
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
