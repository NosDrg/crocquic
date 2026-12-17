package directquic

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/schollz/croc/v11/src/utils"
)

func TestGatherCandidatesMergesDeduplicatesAndRanks(t *testing.T) {
	locals := []utils.LocalAddressCandidate{
		{Interface: "Wi-Fi", Addr: netip.MustParseAddr("fe80::1%Wi-Fi")},
		{Interface: "docker0", Addr: netip.MustParseAddr("172.17.0.1")},
		{Interface: "Tailscale", Addr: netip.MustParseAddr("100.101.54.60")},
		{Interface: "Wi-Fi", Addr: netip.MustParseAddr("192.168.1.20")},
		{Interface: "Ethernet", Addr: netip.MustParseAddr("192.168.1.10")},
		{Interface: "Ethernet", Addr: netip.MustParseAddr("192.168.1.10")}, // duplicate
		{Interface: "lo", Addr: netip.MustParseAddr("127.0.0.1")},          // loopback excluded
		{Interface: "eth0", Addr: netip.MustParseAddr("0.0.0.0")},          // unspecified excluded
	}
	reflexive := []string{
		"203.0.113.5:51234",
		"203.0.113.5:51234", // duplicate
		"127.0.0.1:51234",   // loopback excluded
		"0.0.0.0:51234",     // unspecified excluded
		"invalid-addr",
	}

	got := GatherCandidates(locals, 9009, reflexive, false)
	wantAddrs := []struct {
		typ  CandidateType
		addr string
	}{
		{CandidateHost, "192.168.1.10:9009"},
		{CandidateHost, "192.168.1.20:9009"},
		{CandidateSrflx, "203.0.113.5:51234"},
		{CandidateHost, "100.101.54.60:9009"},
		{CandidateHost, "172.17.0.1:9009"},
		{CandidateHost, "[fe80::1%Wi-Fi]:9009"},
	}

	if len(got) != len(wantAddrs) {
		t.Fatalf("got %d candidates (%+v), want %d", len(got), got, len(wantAddrs))
	}
	for i, want := range wantAddrs {
		if got[i].Type != want.typ || got[i].Addr != want.addr {
			t.Fatalf("index %d: got (%s, %s), want (%s, %s)", i, got[i].Type, got[i].Addr, want.typ, want.addr)
		}
	}
	if err := ValidateCandidates(got); err != nil {
		t.Fatalf("ValidateCandidates rejected valid list: %v", err)
	}
}

func TestSignalBackwardCompatibilityWithObservedCandidates(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	base := Signal{
		Version:  1,
		ID:       "0123456789abcdef0123456789abcdef",
		Ufrag:    "ufrag1234",
		Password: "password1234567890123456",
		Pin:      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Streams:  4,
	}

	// Older peer signal without ObservedCandidates parses cleanly.
	rawOld, err := sign(key, base)
	if err != nil {
		t.Fatal(err)
	}
	parsedOld, err := Parse(rawOld, key)
	if err != nil {
		t.Fatalf("failed to parse older signal: %v", err)
	}
	if len(parsedOld.ObservedCandidates) != 0 {
		t.Fatalf("expected empty ObservedCandidates, got %+v", parsedOld.ObservedCandidates)
	}

	// Newer signal with ObservedCandidates round-trips and validates cleanly.
	base.ObservedCandidates = []Candidate{
		{Type: CandidateSrflx, Addr: "203.0.113.5:51234", Priority: 760},
	}
	rawNew, err := sign(key, base)
	if err != nil {
		t.Fatal(err)
	}
	parsedNew, err := Parse(rawNew, key)
	if err != nil {
		t.Fatalf("failed to parse signal with ObservedCandidates: %v", err)
	}
	if len(parsedNew.ObservedCandidates) != 1 || parsedNew.ObservedCandidates[0].Addr != "203.0.113.5:51234" {
		t.Fatalf("unexpected ObservedCandidates: %+v", parsedNew.ObservedCandidates)
	}
}
