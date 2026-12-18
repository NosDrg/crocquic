package croc

import (
	"net"
	"net/netip"
	"strconv"

	"github.com/schollz/croc/v11/src/directquic"
	"github.com/schollz/croc/v11/src/utils"
)

// gatherDirectCandidates collects prioritized local host candidates (respecting
// --iface) plus any relay-observed reflexive (srflx) IP:Port for encrypted
// exchange inside SenderInfo and RemoteFileRequest.
func (c *Client) gatherDirectCandidates() []directquic.Candidate {
	if c.Options.RelayOnly {
		return nil
	}
	localPort := 0
	if c.localRelayPort != "" {
		if p, err := strconv.Atoi(c.localRelayPort); err == nil {
			localPort = p
		}
	}
	if localPort == 0 {
		if conn := c.connection(0); conn != nil && conn.Connection() != nil && conn.Connection().LocalAddr() != nil {
			if _, pStr, err := net.SplitHostPort(conn.Connection().LocalAddr().String()); err == nil {
				if p, pErr := strconv.Atoi(pStr); pErr == nil {
					localPort = p
				}
			}
		}
	}

	var localCandidates []utils.LocalAddressCandidate
	if ips, err := c.lookupLocalIPs(); err == nil {
		for _, ipStr := range ips {
			if addr, parseErr := netip.ParseAddr(ipStr); parseErr == nil {
				localCandidates = append(localCandidates, utils.LocalAddressCandidate{
					Interface: c.Options.Interface,
					Addr:      addr.Unmap(),
				})
			}
		}
	}

	var reflexive []string
	if c.ExternalIP != "" {
		if _, _, err := net.SplitHostPort(c.ExternalIP); err == nil {
			reflexive = append(reflexive, c.ExternalIP)
		}
	}

	return directquic.GatherCandidates(localCandidates, localPort, reflexive, false)
}

func (c *Client) recordPeerDirectCandidates(candidates []directquic.Candidate) {
	if len(candidates) == 0 {
		return
	}
	if err := directquic.ValidateCandidates(candidates); err != nil {
		return
	}
	copied := make([]directquic.Candidate, len(candidates))
	copy(copied, candidates)
	c.peerDirectCandidates = copied
}
