package croc

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/schollz/croc/v11/src/comm"
	"github.com/schollz/croc/v11/src/directquic"
	"github.com/schollz/croc/v11/src/directtransport"
	"github.com/schollz/peerdiscovery"
)

func TestClassifyTransferRoute(t *testing.T) {
	tests := []struct {
		name       string
		directP2P  bool
		peerAddr   string
		ifaceName  string
		wantTag    string
		wantNotice bool
	}{
		{
			name:       "remote relay",
			directP2P:  false,
			peerAddr:   "34.120.1.2:9009",
			wantTag:    "relay",
			wantNotice: false,
		},
		{
			name:       "local LAN IPv4",
			directP2P:  true,
			peerAddr:   "192.168.1.42:9009",
			wantTag:    "local-lan-ipv4",
			wantNotice: false,
		},
		{
			name:       "direct WAN punched IPv4",
			directP2P:  true,
			peerAddr:   "203.0.113.5:51234",
			wantTag:    "direct-wan",
			wantNotice: false,
		},
		{
			name:       "local Tailscale CGNAT IPv4",
			directP2P:  true,
			peerAddr:   "100.101.54.60:9009",
			wantTag:    "local-vpn",
			wantNotice: true,
		},
		{
			name:       "local VPN by interface name",
			directP2P:  true,
			peerAddr:   "10.8.0.2:9009",
			ifaceName:  "wg0",
			wantTag:    "local-vpn",
			wantNotice: true,
		},
		{
			name:       "local IPv6 link-local",
			directP2P:  true,
			peerAddr:   "[fe80::1%Wi-Fi]:9009",
			wantTag:    "local-ipv6-linklocal",
			wantNotice: true,
		},
		{
			name:       "local global IPv6",
			directP2P:  true,
			peerAddr:   "[2001:db8::5]:9009",
			wantTag:    "local-lan-ipv6",
			wantNotice: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tag, notice := ClassifyTransferRoute(tc.directP2P, tc.peerAddr, tc.ifaceName)
			if tag != tc.wantTag {
				t.Fatalf("got tag %q, want %q", tag, tc.wantTag)
			}
			if tc.wantNotice && notice == "" {
				t.Fatalf("expected non-empty notice for %s", tc.name)
			}
			if !tc.wantNotice && notice != "" {
				t.Fatalf("expected empty notice for %s, got %q", tc.name, notice)
			}
		})
	}
}

func TestDiscoveredRelayAddressesPrioritizesLANOverVPNAndLinkLocal(t *testing.T) {
	discoveries := []peerdiscovery.Discovered{
		{Address: "fe80::1%Wi-Fi", Payload: []byte("croc-quic-v1:9009")},
		{Address: "100.101.54.60", Payload: []byte("croc-quic-v1:9009")},
		{Address: "192.168.1.50", Payload: []byte("croc-quic-v1:9009")},
	}

	got := discoveredRelayAddresses(discoveries, true)
	want := []string{
		"192.168.1.50:9009",
		"100.101.54.60:9009",
		"[fe80::1%Wi-Fi]:9009",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("index %d: got %q, want %q (full=%v)", i, got[i], want[i], got)
		}
	}
}

func TestClientRejectsUnknownInterfaceFlag(t *testing.T) {
	_, err := New(Options{
		SharedSecret: "test-code-1234",
		Interface:    "definitely-nonexistent-iface-9999",
	})
	if err == nil {
		t.Fatal("expected error for unknown --iface, got nil")
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected 'not found' in error, got: %v", err)
	}
}

func TestDirectPunchFailureFallsBackToRelayRoute(t *testing.T) {
	punchErr := directquic.PunchError{
		Reason: directquic.PunchReasonTimeoutSymmetricNAT,
		Err:    context.DeadlineExceeded,
	}
	if got := directquic.ClassifyPunchFailure(punchErr); got != directquic.PunchReasonTimeoutSymmetricNAT {
		t.Fatalf("got reason %q, want %q", got, directquic.PunchReasonTimeoutSymmetricNAT)
	}

	c := &Client{
		Options: Options{
			IsSender:         true,
			Transport:        TransportAuto,
			P2PSingleEncrypt: true,
		},
	}
	if !c.directFallbackAllowed() {
		t.Fatal("expected TransportAuto sender to allow relay fallback")
	}

	// Simulate fallback to relay after direct punch failure.
	c.selectedDataTransport.Store(selectedTransportRelay)
	c.setRelayControlRoute("relay.example.com:9009", "cap", false)

	tag, notice := ClassifyTransferRoute(c.peerToPeerDataPath(), "relay.example.com:9009", "")
	if tag != "relay" || notice != "" {
		t.Fatalf("after fallback got (%q, %q), want (\"relay\", \"\")", tag, notice)
	}
	if _, ok := c.senderP2PSingleEncryptOffer(); ok {
		t.Fatal("relay fallback must strictly keep AES-GCM enabled")
	}
}

func TestDiscoveredRelayAddressesFiltersTunnelIPv6AndPrefersPrivateIPv4LAN(t *testing.T) {
	discoveries := []peerdiscovery.Discovered{
		{Address: "2001:0:14c9:d700:381a:107:fecb:a774", Payload: []byte("croc-quic-v1:9009")}, // Teredo
		{Address: "2002:c000:0201::1", Payload: []byte("croc-quic-v1:9009")},                   // 6to4
		{Address: "fe80::5efe:192.168.1.10", Payload: []byte("croc-quic-v1:9009")},             // ISATAP
		{Address: "fe80::1%Wi-Fi", Payload: []byte("croc-quic-v1:9009")},                       // IPv6 link-local
		{Address: "2405:4802:8000::1", Payload: []byte("croc-quic-v1:9009")},                   // Global IPv6
		{Address: "192.168.100.250", Payload: []byte("croc-quic-v1:9009")},                     // Private IPv4 LAN
	}

	got := discoveredRelayAddresses(discoveries, true)
	want := []string{
		"192.168.100.250:9009",
		"[2405:4802:8000::1]:9009",
		"[fe80::1%Wi-Fi]:9009",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("index %d: got %q, want %q (full=%v)", i, got[i], want[i], got)
		}
	}
}

type stubAddrConn struct {
	net.Conn
	localAddr  net.Addr
	remoteAddr net.Addr
}

func (s *stubAddrConn) LocalAddr() net.Addr  { return s.localAddr }
func (s *stubAddrConn) RemoteAddr() net.Addr { return s.remoteAddr }

func TestDirectQUICDisplayAndRouteUseActiveDataChannelOverControlIPv6(t *testing.T) {
	ctrlA, ctrlB := net.Pipe()
	defer ctrlA.Close()
	defer ctrlB.Close()
	dataA, dataB := net.Pipe()
	defer dataA.Close()
	defer dataB.Close()

	ctrlConn := &stubAddrConn{
		Conn:       ctrlA,
		localAddr:  &net.UDPAddr{IP: net.ParseIP("2405:4802:8000::10"), Port: 9009},
		remoteAddr: &net.UDPAddr{IP: net.ParseIP("2405:4802:8000::20"), Port: 54321},
	}
	dataConn := &stubAddrConn{
		Conn:       dataA,
		localAddr:  &net.UDPAddr{IP: net.ParseIP("192.168.100.250"), Port: 51000},
		remoteAddr: &net.UDPAddr{IP: net.ParseIP("192.168.100.12"), Port: 52000},
	}

	c := &Client{
		Options:             Options{IsSender: true, UseQUIC: true, OnlyLocal: true},
		ExternalIP:          "2405:4802:8000::10",
		ExternalIPConnected: "2405:4802:8000::20",
		conn:                []*comm.Comm{comm.New(ctrlConn), comm.New(dataConn)},
	}
	c.selectedDataTransport.Store(selectedTransportDirect)
	c.direct.bundle = &directDataBundle{
		stats: func() directtransport.BundleStats {
			return directtransport.BundleStats{Path: "direct-quic", StreamCount: 4}
		},
	}

	tag, notice := c.transferRouteSummary()
	if tag != "local-lan-ipv4" || notice != "" {
		t.Fatalf("transferRouteSummary() = (%q, %q), want (\"local-lan-ipv4\", \"\")", tag, notice)
	}
	if dir := c.transferDirection(); dir != "192.168.100.250->192.168.100.12" {
		t.Fatalf("transferDirection() = %q, want \"192.168.100.250->192.168.100.12\"", dir)
	}

	// Verify receiver direction formatting as well.
	c.Options.IsSender = false
	if dir := c.transferDirection(); dir != "192.168.100.250<-192.168.100.12" {
		t.Fatalf("receiver transferDirection() = %q, want \"192.168.100.250<-192.168.100.12\"", dir)
	}

	// Verify Teredo is never treated as a public IP in preferredPublicIP.
	if got := preferredPublicIP("192.168.100.250:9009", []string{"2001:0:14c9:d700:381a:107:fecb:a774"}); got != "192.168.100.250" {
		t.Fatalf("preferredPublicIP selected Teredo: got %q", got)
	}
}
