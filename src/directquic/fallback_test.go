package directquic

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDefaultPunchTimeoutReduced(t *testing.T) {
	if DefaultPunchTimeout != 1800*time.Millisecond {
		t.Fatalf("expected DefaultPunchTimeout=1.8s, got %s", DefaultPunchTimeout)
	}
	if defaultSTUNGatherTimeout > 800*time.Millisecond {
		t.Fatalf("expected defaultSTUNGatherTimeout<=800ms, got %s", defaultSTUNGatherTimeout)
	}
}

func TestDirectFailFastEmptyRemoteCandidates(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	_, pin, err := identity()
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	idBytes := make([]byte, 16)
	_, _ = rand.Read(idBytes)

	emptyOffer, err := sign(key, Signal{
		Version:  1,
		ID:       hex.EncodeToString(idBytes),
		Ufrag:    "testufrag",
		Password: strings.Repeat("p", 24),
		Pin:      pin,
		Streams:  4,
	})
	if err != nil {
		t.Fatalf("sign empty offer: %v", err)
	}

	t.Run("dial-fails-fast-on-empty-offer", func(t *testing.T) {
		start := time.Now()
		bundle, err := Dial(context.Background(), key, emptyOffer, Config{
			Streams:      4,
			PunchTimeout: 5 * time.Second,
		}, func(string) error {
			t.Fatal("sendAnswer must not be called when offer has no viable candidates")
			return nil
		})
		elapsed := time.Since(start)
		if bundle != nil {
			_ = bundle.Close()
		}
		if err == nil {
			t.Fatal("expected Dial to fail when remote offer has no candidates")
		}
		var pe PunchError
		if !errors.As(err, &pe) || pe.Reason != PunchReasonUnreachable {
			t.Fatalf("expected PunchError(%s), got %T: %v", PunchReasonUnreachable, err, err)
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("Dial took %s on empty candidates; expected fail-fast (<500ms)", elapsed)
		}
	})

	t.Run("accept-fails-fast-on-empty-answer", func(t *testing.T) {
		ln, err := Listen(context.Background(), key, Config{
			Streams:         4,
			BindIP:          "127.0.0.1",
			IncludeLoopback: true,
			PunchTimeout:    5 * time.Second,
		})
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		defer ln.Close()

		offerSig, err := Parse(ln.Offer(), key)
		if err != nil {
			t.Fatalf("Parse offer: %v", err)
		}
		emptyAnswer, err := sign(key, Signal{
			Version:  1,
			ID:       offerSig.ID,
			Ufrag:    "answrufrag",
			Password: strings.Repeat("q", 24),
			Pin:      pin,
			Streams:  offerSig.Streams,
		})
		if err != nil {
			t.Fatalf("sign empty answer: %v", err)
		}
		if err := ln.Answer(emptyAnswer); err != nil {
			t.Fatalf("Answer: %v", err)
		}

		start := time.Now()
		bundle, err := ln.Accept(context.Background())
		elapsed := time.Since(start)
		if bundle != nil {
			_ = bundle.Close()
		}
		if err == nil {
			t.Fatal("expected Accept to fail when remote answer has no candidates")
		}
		var pe PunchError
		if !errors.As(err, &pe) || pe.Reason != PunchReasonUnreachable {
			t.Fatalf("expected PunchError(%s), got %T: %v", PunchReasonUnreachable, err, err)
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("Accept took %s on empty candidates; expected fail-fast (<500ms)", elapsed)
		}
	})
}
