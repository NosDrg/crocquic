package relay

import (
	"context"
	"testing"
	"time"
)

func TestParseObservedUDPAddrValidation(t *testing.T) {
	addr, err := ParseObservedUDPAddr("203.0.113.42:54321")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if addr.IP.String() != "203.0.113.42" || addr.Port != 54321 {
		t.Fatalf("got %v, want 203.0.113.42:54321", addr)
	}

	addr6, err := ParseObservedUDPAddr("[2001:db8::9]:41234")
	if err != nil {
		t.Fatalf("unexpected IPv6 error: %v", err)
	}
	if addr6.IP.String() != "2001:db8::9" || addr6.Port != 41234 {
		t.Fatalf("got %v, want [2001:db8::9]:41234", addr6)
	}

	for _, bad := range []string{"", "203.0.113.42", "0.0.0.0:9009", "224.0.0.1:9009", "203.0.113.42:0", "not-an-ip:9009"} {
		if _, err := ParseObservedUDPAddr(bad); err == nil {
			t.Fatalf("expected error for invalid observed addr %q", bad)
		}
	}
}

func TestQueryObservedAddrReportsLoopbackEndpoint(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, address, stopServer := startConfiguredTestServer(t)
	defer stopServer()

	observed, err := QueryObservedAddr(ctx, address, "pass123")
	if err != nil {
		t.Fatalf("QueryObservedAddr failed: %v", err)
	}
	if observed.IP.String() != "127.0.0.1" {
		t.Fatalf("expected loopback observed IP 127.0.0.1, got %s", observed.IP)
	}
	if observed.Port < 1 || observed.Port > 65535 {
		t.Fatalf("expected valid UDP port, got %d", observed.Port)
	}
}
