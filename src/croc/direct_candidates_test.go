package croc

import (
	"encoding/json"
	"testing"

	"github.com/schollz/croc/v11/src/directquic"
)

func TestDirectCandidatesGatherAndBackwardCompat(t *testing.T) {
	c := &Client{
		localRelayPort: "9009",
		ExternalIP:     "198.51.100.77:54321",
		localIPLookup: func() ([]string, error) {
			return []string{"192.168.1.33", "100.101.54.60"}, nil
		},
	}

	candidates := c.gatherDirectCandidates()
	if len(candidates) != 3 {
		t.Fatalf("expected 3 candidates (2 host + 1 srflx), got %+v", candidates)
	}
	foundSrflx := false
	for _, cand := range candidates {
		if cand.Type == directquic.CandidateSrflx && cand.Addr == "198.51.100.77:54321" {
			foundSrflx = true
		}
	}
	if !foundSrflx {
		t.Fatalf("expected relay-observed srflx candidate in %+v", candidates)
	}

	// Backward compatibility: older SenderInfo / RemoteFileRequest JSON without
	// DirectCandidates unmarshals cleanly and leaves peerDirectCandidates empty.
	var oldInfo SenderInfo
	if err := json.Unmarshal([]byte(`{"NoCompress":true,"HashAlgorithm":"xxhash"}`), &oldInfo); err != nil {
		t.Fatalf("unmarshal legacy SenderInfo: %v", err)
	}
	c.recordPeerDirectCandidates(oldInfo.DirectCandidates)
	if len(c.peerDirectCandidates) != 0 {
		t.Fatalf("expected empty peerDirectCandidates for legacy peer, got %+v", c.peerDirectCandidates)
	}

	// Newer peer with DirectCandidates records them cleanly.
	c.recordPeerDirectCandidates(candidates)
	if len(c.peerDirectCandidates) != len(candidates) {
		t.Fatalf("expected %d recorded candidates, got %d", len(candidates), len(c.peerDirectCandidates))
	}
}
