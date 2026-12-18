package utils

import (
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestRankLocalAddressPriorityOrder(t *testing.T) {
	candidates := []LocalAddressCandidate{
		{Interface: "Wi-Fi", Addr: netip.MustParseAddr("fe80::1%Wi-Fi")},
		{Interface: "vEthernet (WSL)", Addr: netip.MustParseAddr("172.24.0.1")},
		{Interface: "docker0", Addr: netip.MustParseAddr("172.17.0.1")},
		{Interface: "Tailscale", Addr: netip.MustParseAddr("100.101.54.60")},
		{Interface: "wg0", Addr: netip.MustParseAddr("10.8.0.2")},
		{Interface: "en0", Addr: netip.MustParseAddr("2001:db8::20")},
		{Interface: "en0", Addr: netip.MustParseAddr("192.168.50.2")},
		{Interface: "Wi-Fi", Addr: netip.MustParseAddr("192.168.1.20")},
		{Interface: "Ethernet", Addr: netip.MustParseAddr("192.168.1.10")},
	}

	SortLocalAddressCandidates(candidates)

	wantOrder := []struct {
		iface string
		addr  string
		rank  int
	}{
		{"Ethernet", "192.168.1.10", RankPhysicalEthernetIPv4},
		{"Wi-Fi", "192.168.1.20", RankPhysicalWiFiIPv4},
		{"en0", "192.168.50.2", RankOtherRoutable},
		{"en0", "2001:db8::20", RankOtherRoutable},
		{"Tailscale", "100.101.54.60", RankOverlayVPN},
		{"wg0", "10.8.0.2", RankOverlayVPN},
		{"docker0", "172.17.0.1", RankVirtualBridge},
		{"vEthernet (WSL)", "172.24.0.1", RankVirtualBridge},
		{"Wi-Fi", "fe80::1%Wi-Fi", RankIPv6LinkLocal},
	}

	if len(candidates) != len(wantOrder) {
		t.Fatalf("got %d candidates, want %d", len(candidates), len(wantOrder))
	}
	for i, want := range wantOrder {
		got := candidates[i]
		gotRank := RankLocalAddress(got.Interface, got.Addr)
		if got.Interface != want.iface || got.Addr.String() != want.addr || gotRank != want.rank {
			t.Fatalf("index %d: got (%s, %s, rank=%d), want (%s, %s, rank=%d)",
				i, got.Interface, got.Addr, gotRank, want.iface, want.addr, want.rank)
		}
	}
}

func TestResolveInterfaceByName(t *testing.T) {
	ifaces := []net.Interface{
		{Index: 1, Name: "Ethernet"},
		{Index: 2, Name: "Wi-Fi"},
		{Index: 3, Name: "Tailscale"},
		{Index: 4, Name: "vEthernet (Default Switch)"},
	}

	// Exact case-insensitive match.
	got, err := ResolveInterfaceByName("wi-fi", ifaces)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Name != "Wi-Fi" {
		t.Fatalf("got %q, want %q", got.Name, "Wi-Fi")
	}

	// Substring match (exact match preferred when present, substring otherwise).
	got, err = ResolveInterfaceByName("tail", ifaces)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Name != "Tailscale" {
		t.Fatalf("got %q, want %q", got.Name, "Tailscale")
	}

	// Unknown interface returns a clear error listing available interfaces.
	_, err = ResolveInterfaceByName("eth99", ifaces)
	if err == nil {
		t.Fatal("expected error for unknown interface, got nil")
	}
	for _, name := range []string{"Ethernet", "Wi-Fi", "Tailscale"} {
		if !strings.Contains(err.Error(), name) {
			t.Fatalf("error %q did not list available interface %q", err.Error(), name)
		}
	}
}

func TestDisallowedTunnelIPsAndInterfaces(t *testing.T) {
	disallowed := []string{
		"2001:0:14c9:d700:381a:107:fecb:a774",
		"2002:c000:0201::1",
		"fe80::5efe:192.168.1.10",
		"fe80::200:5efe:192.168.1.10",
	}
	for _, s := range disallowed {
		if !IsDisallowedTunnelIP(netip.MustParseAddr(s)) {
			t.Errorf("expected %s to be disallowed", s)
		}
	}
	allowed := []string{
		"192.168.100.250",
		"10.0.0.5",
		"2405:4802:8000::1",
	}
	for _, s := range allowed {
		if IsDisallowedTunnelIP(netip.MustParseAddr(s)) {
			t.Errorf("expected %s to be allowed", s)
		}
	}
	for _, iface := range []string{"Teredo Tunneling Pseudo-Interface", "Microsoft ISATAP Adapter", "6to4 Adapter", "ip6tnl0", "sit0"} {
		if !IsDisallowedTunnelInterfaceName(iface) {
			t.Errorf("expected interface %q to be disallowed", iface)
		}
	}
	for _, iface := range []string{"Wi-Fi", "Ethernet", "eth0", "en0"} {
		if IsDisallowedTunnelInterfaceName(iface) {
			t.Errorf("expected interface %q to be allowed", iface)
		}
	}

	// Verify localIPsFromAddrs strips Teredo/6to4/ISATAP while keeping IPv4 LAN and Global IPv6.
	addrs := []net.Addr{
		&net.IPNet{IP: net.ParseIP("2001:0:14c9:d700:381a:107:fecb:a774"), Mask: net.CIDRMask(64, 128)},
		&net.IPNet{IP: net.ParseIP("2002:c000:0201::1"), Mask: net.CIDRMask(48, 128)},
		&net.IPNet{IP: net.ParseIP("fe80::5efe:192.168.1.10"), Mask: net.CIDRMask(64, 128)},
		&net.IPNet{IP: net.ParseIP("192.168.100.250"), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("2405:4802:8000::1"), Mask: net.CIDRMask(64, 128)},
	}
	got := localIPsFromAddrs(addrs)
	if len(got) != 2 || got[0] != "192.168.100.250" || got[1] != "2405:4802:8000::1" {
		t.Fatalf("localIPsFromAddrs() = %v, want [192.168.100.250 2405:4802:8000::1]", got)
	}
}
