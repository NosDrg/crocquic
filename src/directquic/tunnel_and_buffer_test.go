package directquic

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	stdlog "log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/ice/v4"
	"github.com/schollz/croc/v11/src/utils"
)

func TestFilterDisallowedTunnelIPs(t *testing.T) {
	disallowed := []struct {
		name string
		ip   string
	}{
		{"teredo-windows", "2001:0:14c9:d700:381a:107:fecb:a774"},
		{"teredo-base", "2001::1"},
		{"6to4", "2002:c000:0201::1"},
		{"isatap-0000", "fe80::5efe:192.168.1.10"},
		{"isatap-0200", "fe80::200:5efe:192.168.1.10"},
		{"ipv6-doc", "2001:db8::1"},
		{"ipv6-benchmark", "2001:2::1"},
		{"ipv6-discard", "100::1"},
		{"unspecified-v6", "::"},
		{"unspecified-v4", "0.0.0.0"},
		{"multicast-v6", "ff02::1"},
		{"multicast-v4", "224.0.0.1"},
	}
	for _, tc := range disallowed {
		ip := net.ParseIP(tc.ip)
		if !isDisallowedTunnelIP(ip) {
			t.Errorf("%s (%s): expected disallowed, got allowed", tc.name, tc.ip)
		}
	}

	allowed := []struct {
		name string
		ip   string
	}{
		{"ipv4-lan-192", "192.168.100.250"},
		{"ipv4-lan-10", "10.0.0.42"},
		{"ipv4-lan-172", "172.16.5.10"},
		{"ipv4-public", "93.184.216.34"},
		{"ipv4-loopback", "127.0.0.1"},
		{"ipv6-global-vnpt", "2405:4802:8000::1"},
		{"ipv6-global-cf", "2606:4700:4700::1111"},
		{"ipv6-loopback", "::1"},
	}
	for _, tc := range allowed {
		ip := net.ParseIP(tc.ip)
		if isDisallowedTunnelIP(ip) {
			t.Errorf("%s (%s): expected allowed, got disallowed", tc.name, tc.ip)
		}
	}

	if !isDisallowedTunnelInterface("Teredo Tunneling Pseudo-Interface") {
		t.Error("expected Teredo interface name to be disallowed")
	}
	if !isDisallowedTunnelInterface("Microsoft ISATAP Adapter #2") {
		t.Error("expected ISATAP interface name to be disallowed")
	}
	if !isDisallowedTunnelInterface("6to4 Adapter") {
		t.Error("expected 6to4 interface name to be disallowed")
	}
	if isDisallowedTunnelInterface("Wi-Fi") || isDisallowedTunnelInterface("eth0") {
		t.Error("expected normal LAN interface names to be allowed")
	}

	// Verify GatherCandidates strips tunnel IPs and ranks private IPv4 LAN above Global IPv6.
	locals := []utils.LocalAddressCandidate{
		{Interface: "Teredo Tunneling Pseudo-Interface", Addr: netip.MustParseAddr("2001:0:14c9:d700:381a:107:fecb:a774")},
		{Interface: "eth0", Addr: netip.MustParseAddr("2002:c000:0201::1")},
		{Interface: "eth0", Addr: netip.MustParseAddr("fe80::5efe:192.168.1.10")},
		{Interface: "eth0", Addr: netip.MustParseAddr("2405:4802:8000::1")},
		{Interface: "eth0", Addr: netip.MustParseAddr("192.168.100.250")},
	}
	reflexive := []string{
		"[2001:0:14c9:d700:381a:107:fecb:a774]:54321",
		"[2002:c000:0201::1]:54321",
	}
	got := GatherCandidates(locals, 9009, reflexive, false)
	if len(got) != 2 {
		t.Fatalf("expected 2 candidates after filtering tunnels, got %d: %+v", len(got), got)
	}
	if got[0].Addr != "192.168.100.250:9009" {
		t.Fatalf("expected IPv4 LAN first, got %+v", got)
	}
	if got[1].Addr != "[2405:4802:8000::1]:9009" {
		t.Fatalf("expected Global IPv6 second, got %+v", got)
	}
	if got[0].Priority <= got[1].Priority {
		t.Fatalf("expected IPv4 LAN priority (%d) > Global IPv6 priority (%d)", got[0].Priority, got[1].Priority)
	}

	// Verify remote candidate prioritization boosts private IPv4 LAN above Global IPv6.
	v4Cand, err := ice.NewCandidateHost(&ice.CandidateHostConfig{
		Network:   "udp",
		Address:   "192.168.100.250",
		Port:      50000,
		Component: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	v6Cand, err := ice.NewCandidateHost(&ice.CandidateHostConfig{
		Network:   "udp",
		Address:   "2405:4802:8000::1",
		Port:      50000,
		Component: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	pV4 := prioritizeRemoteHostCandidate(v4Cand)
	pV6 := prioritizeRemoteHostCandidate(v6Cand)
	if pV4.Priority() <= pV6.Priority() {
		t.Fatalf("expected prioritized IPv4 LAN host (%d) > Global IPv6 host (%d)", pV4.Priority(), pV6.Priority())
	}
}

func TestDirectQUICPacketConnBufferMethodsAndNoWarning(t *testing.T) {
	// Compile-time + runtime check that packetConn satisfies quic-go's buffer interfaces.
	var pc net.PacketConn = &packetConn{}
	if _, ok := pc.(interface{ SetReadBuffer(int) error }); !ok {
		t.Fatal("packetConn does not implement SetReadBuffer(int) error")
	}
	if _, ok := pc.(interface{ SetWriteBuffer(int) error }); !ok {
		t.Fatal("packetConn does not implement SetWriteBuffer(int) error")
	}

	// Capture Go's standard log output (where quic-go logs UDP buffer warnings).
	var logBuf bytes.Buffer
	origOut := stdlog.Writer()
	stdlog.SetOutput(&logBuf)
	defer stdlog.SetOutput(origOut)

	const (
		numStreams = 4
		perStream  = 512 * 1024 // 2 MiB total across 4 streams
	)

	key := bytes.Repeat([]byte{0x42}, 32)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cfg := Config{
		Streams:         numStreams,
		BindIP:          "127.0.0.1",
		IncludeLoopback: true,
		PunchTimeout:    10 * time.Second,
	}
	ln, err := Listen(ctx, key, cfg)
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()

	type acceptResult struct {
		bundle *Bundle
		err    error
	}
	accCh := make(chan acceptResult, 1)
	go func() {
		b, aErr := ln.Accept(ctx)
		accCh <- acceptResult{bundle: b, err: aErr}
	}()

	clientBundle, err := Dial(ctx, key, ln.Offer(), cfg, ln.Answer)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer clientBundle.Close()

	acc := <-accCh
	if acc.err != nil {
		t.Fatalf("Accept failed: %v", acc.err)
	}
	serverBundle := acc.bundle
	defer serverBundle.Close()

	payloads := make([][]byte, numStreams)
	for i := range numStreams {
		payloads[i] = make([]byte, perStream)
		if _, err := rand.Read(payloads[i]); err != nil {
			t.Fatal(err)
		}
	}

	var wg sync.WaitGroup
	errCh := make(chan error, numStreams*2)
	for i := range numStreams {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			if _, wErr := serverBundle.Connections[idx].Write(payloads[idx]); wErr != nil {
				errCh <- wErr
			}
		}(i)
		go func(idx int) {
			defer wg.Done()
			got := make([]byte, perStream)
			if _, rErr := io.ReadFull(clientBundle.Connections[idx], got); rErr != nil {
				errCh <- rErr
				return
			}
			if sha256.Sum256(got) != sha256.Sum256(payloads[idx]) {
				errCh <- io.ErrUnexpectedEOF
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("4-stream directquic transfer error: %v", e)
	}

	if strings.Contains(logBuf.String(), "Not a *net.UDPConn?") {
		t.Fatalf("quic-go emitted UDP buffer warning on directquic: %s", logBuf.String())
	}
}

func TestDirectQUICPrefersIPv4OverIPv6AndBlocksTunnelIPv6(t *testing.T) {
	key := bytes.Repeat([]byte{0x6B}, 32)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cfg := Config{
		Streams:         2,
		IncludeLoopback: true,
		PunchTimeout:    10 * time.Second,
	}
	ln, err := Listen(ctx, key, cfg)
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()

	// Verify no gathered offer candidate is a disallowed tunnel IPv6 address.
	parsedOffer, err := Parse(ln.Offer(), key)
	if err != nil {
		t.Fatalf("Parse offer failed: %v", err)
	}
	for _, raw := range parsedOffer.Candidates {
		c, uErr := ice.UnmarshalCandidate(raw)
		if uErr != nil {
			t.Fatalf("UnmarshalCandidate failed: %v", uErr)
		}
		if ip := net.ParseIP(c.Address()); isDisallowedTunnelIP(ip) {
			t.Fatalf("offer leaked disallowed tunnel candidate: %s", c.Address())
		}
	}

	type acceptResult struct {
		bundle *Bundle
		err    error
	}
	accCh := make(chan acceptResult, 1)
	go func() {
		b, aErr := ln.Accept(ctx)
		accCh <- acceptResult{bundle: b, err: aErr}
	}()

	clientBundle, err := Dial(ctx, key, ln.Offer(), cfg, ln.Answer)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer clientBundle.Close()

	acc := <-accCh
	if acc.err != nil {
		t.Fatalf("Accept failed: %v", acc.err)
	}
	defer acc.bundle.Close()

	remoteHost, _, err := net.SplitHostPort(clientBundle.conn.RemoteAddr().String())
	if err != nil {
		t.Fatalf("split remote addr %q: %v", clientBundle.conn.RemoteAddr().String(), err)
	}
	remoteIP := net.ParseIP(strings.Trim(remoteHost, "[]"))
	if remoteIP == nil {
		t.Fatalf("invalid remote IP %q", remoteHost)
	}
	if isDisallowedTunnelIP(remoteIP) {
		t.Fatalf("selected disallowed tunnel IPv6 address: %s", remoteIP)
	}
	if remoteIP.To4() == nil {
		t.Fatalf("expected IPv4 selection when IPv4 is available, got IPv6 %s", remoteIP)
	}
	t.Logf("directquic selected IPv4 peer addr: %s", clientBundle.conn.RemoteAddr())
}
