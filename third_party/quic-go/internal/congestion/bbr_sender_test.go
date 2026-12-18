package congestion

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

type bbrTestClock struct {
	now monotime.Time
}

func (c *bbrTestClock) Now() monotime.Time {
	return c.now
}

func (c *bbrTestClock) Advance(d time.Duration) {
	c.now = c.now.Add(d)
}

func TestBBRStateTransitionsStartupDrainProbeBWProbeRTT(t *testing.T) {
	clock := &bbrTestClock{now: monotime.Now()}
	rttStats := &utils.RTTStats{}
	connStats := &utils.ConnectionStats{}
	const mss = protocol.ByteCount(1200)
	const linkRTT = 50 * time.Millisecond
	const pktsPerRound = 20 // 24 KB per 50ms => ~480 KB/s constant bottleneck

	b := NewBBRSender(clock, rttStats, connStats, mss, nil)
	if b.mode != bbrStartup || !b.InSlowStart() {
		t.Fatalf("expected initial mode bbrStartup, got %v", b.mode)
	}

	var pn protocol.PacketNumber = 1
	sendAndAckRound := func(rtt time.Duration, pkts int, inflightAfter protocol.ByteCount) {
		sentStart := clock.Now()
		firstPN := pn
		inFlight := inflightAfter
		// Send a burst of pkts spaced evenly across rtt/2
		step := rtt / time.Duration(max(pkts, 1))
		for i := range pkts {
			b.OnPacketSent(clock.Now(), inFlight, pn, mss, true)
			inFlight += mss
			pn++
			if i+1 < pkts {
				clock.Advance(step / 2)
			}
		}
		// Advance so ACKs arrive at sentStart + rtt
		if target := sentStart.Add(rtt); target > clock.Now() {
			clock.Advance(target.Sub(clock.Now()))
		}
		rttStats.UpdateRTT(rtt, 0)
		for i := range pkts {
			ackedPN := firstPN + protocol.PacketNumber(i)
			b.OnPacketAcked(ackedPN, mss, inFlight, clock.Now())
			if inFlight >= mss {
				inFlight -= mss
			}
			clock.Advance(step / 2)
		}
	}

	// Drive rounds at constant bottleneck bandwidth until Startup -> Drain -> ProbeBW.
	sawDrain := false
	sawProbeBW := false
	for round := 0; round < 20; round++ {
		// Pass a large inflight baseline during Startup so we aren't app-limited,
		// then drain once in bbrDrain.
		baseInflight := b.GetCongestionWindow()
		if b.mode == bbrDrain {
			sawDrain = true
			baseInflight = 0
		}
		sendAndAckRound(linkRTT, pktsPerRound, baseInflight)
		if b.mode == bbrDrain {
			sawDrain = true
		}
		if b.mode == bbrProbeBW {
			sawProbeBW = true
			break
		}
	}
	if !sawDrain {
		t.Fatalf("expected BBR to enter bbrDrain after bandwidth plateau, final mode=%v", b.mode)
	}
	if !sawProbeBW {
		t.Fatalf("expected BBR to transition Drain -> ProbeBW, final mode=%v", b.mode)
	}
	if b.InSlowStart() {
		t.Fatal("expected InSlowStart() == false in ProbeBW")
	}

	// Advance past bbrMinRTTFilterLen (10s) with slightly higher RTT so minRTT expires
	// and triggers ProbeBW -> ProbeRTT.
	clock.Advance(bbrMinRTTFilterLen + 100*time.Millisecond)
	sendAndAckRound(linkRTT+10*time.Millisecond, 4, b.GetCongestionWindow())
	if b.mode != bbrProbeRTT {
		t.Fatalf("expected transition ProbeBW -> ProbeRTT after minRTT expiry, got mode=%v", b.mode)
	}
	if got := b.GetCongestionWindow(); got != bbrMinPipeCwndPackets*mss {
		t.Fatalf("expected ProbeRTT CWND=%d, got %d", bbrMinPipeCwndPackets*mss, got)
	}

	// Drain inflight <= 4*MSS to start the 200ms ProbeRTT timer, then advance 250ms
	// and ACK a packet to verify ProbeRTT -> ProbeBW restoration.
	b.OnPacketSent(clock.Now(), 0, pn, mss, true)
	clock.Advance(linkRTT)
	b.OnPacketAcked(pn, mss, mss, clock.Now())
	pn++
	if b.probeRTTDoneStamp.IsZero() {
		t.Fatal("expected probeRTTDoneStamp to be set once inflight <= 4*MSS")
	}

	clock.Advance(bbrProbeRTTDuration + 50*time.Millisecond)
	b.OnPacketSent(clock.Now(), 0, pn, mss, true)
	clock.Advance(linkRTT)
	b.OnPacketAcked(pn, mss, mss, clock.Now())
	pn++

	if b.mode != bbrProbeBW {
		t.Fatalf("expected transition ProbeRTT -> ProbeBW after 200ms hold, got mode=%v", b.mode)
	}
	if b.GetCongestionWindow() <= bbrMinPipeCwndPackets*mss {
		t.Fatalf("expected CWND to restore above min pipe cwnd after ProbeRTT, got %d", b.GetCongestionWindow())
	}
}

func TestBBRRandomEarlyLossDoesNotCollapseCWND(t *testing.T) {
	clock := &bbrTestClock{now: monotime.Now()}
	rttStats := &utils.RTTStats{}
	connStats := &utils.ConnectionStats{}
	const mss = protocol.ByteCount(1200)
	const linkRTT = 200 * time.Millisecond
	// 100 packets * 1200 B / 200ms = 600 KB/s => BDP = 120 KB (100 packets)
	const pktsPerRound = 100

	b := NewBBRSender(clock, rttStats, connStats, mss, nil)

	var pn protocol.PacketNumber = 1
	// Warm up BBR on a 200ms link so btlBw and minRTT are established.
	for round := 0; round < 8; round++ {
		sentStart := clock.Now()
		firstPN := pn
		inFlight := b.GetCongestionWindow()
		step := linkRTT / pktsPerRound
		for i := range pktsPerRound {
			b.OnPacketSent(clock.Now(), inFlight, pn, mss, true)
			inFlight += mss
			pn++
			if i+1 < pktsPerRound {
				clock.Advance(step / 2)
			}
		}
		if target := sentStart.Add(linkRTT); target > clock.Now() {
			clock.Advance(target.Sub(clock.Now()))
		}
		rttStats.UpdateRTT(linkRTT, 0)
		for i := range pktsPerRound {
			b.OnPacketAcked(firstPN+protocol.PacketNumber(i), mss, inFlight, clock.Now())
			if inFlight >= mss {
				inFlight -= mss
			}
			clock.Advance(step / 2)
		}
	}

	bdp := b.bdp()
	if bdp < 50*mss {
		t.Fatalf("expected established BDP >= 50*MSS on 200ms link, got %d", bdp)
	}

	// Inject 2% random loss across 5 rounds (2 lost packets per 100-packet round)
	// and verify CWND never collapses below BDP.
	minObservedCWND := b.GetCongestionWindow()
	for round := 0; round < 5; round++ {
		sentStart := clock.Now()
		firstPN := pn
		inFlight := b.GetCongestionWindow()
		step := linkRTT / pktsPerRound
		for i := range pktsPerRound {
			b.OnPacketSent(clock.Now(), inFlight, pn, mss, true)
			inFlight += mss
			pn++
			if i+1 < pktsPerRound {
				clock.Advance(step / 2)
			}
		}
		if target := sentStart.Add(linkRTT); target > clock.Now() {
			clock.Advance(target.Sub(clock.Now()))
		}
		rttStats.UpdateRTT(linkRTT, 0)
		for i := range pktsPerRound {
			curPN := firstPN + protocol.PacketNumber(i)
			if i == 25 || i == 75 {
				b.OnCongestionEvent(curPN, mss, inFlight)
			} else {
				b.OnPacketAcked(curPN, mss, inFlight, clock.Now())
			}
			if inFlight >= mss {
				inFlight -= mss
			}
			if cwnd := b.GetCongestionWindow(); cwnd < minObservedCWND {
				minObservedCWND = cwnd
			}
			clock.Advance(step / 2)
		}
	}

	if minObservedCWND < bdp {
		t.Fatalf("2%% random loss collapsed BBR CWND below BDP: minCWND=%d < bdp=%d", minObservedCWND, bdp)
	}

	// Verify severe persistent RTO still resets CWND safely to 4*MSS.
	b.OnRetransmissionTimeout(true)
	if got := b.GetCongestionWindow(); got != bbrMinPipeCwndPackets*mss {
		t.Fatalf("expected RTO to reset CWND to %d, got %d", bbrMinPipeCwndPackets*mss, got)
	}
	if !b.InSlowStart() {
		t.Fatal("expected RTO to re-enter Startup")
	}
}

func TestBBRCWNDBoundsAndPacingBudgetMonotonic(t *testing.T) {
	clock := &bbrTestClock{now: monotime.Now()}
	rttStats := &utils.RTTStats{}
	connStats := &utils.ConnectionStats{}
	const mss = protocol.ByteCount(1200)

	b := NewBBRSender(clock, rttStats, connStats, mss, nil)

	// Verify SetMaxDatagramSize maintains >= 4*MSS bound.
	b.SetMaxDatagramSize(1452)
	if got := b.GetCongestionWindow(); got < bbrMinPipeCwndPackets*1452 {
		t.Fatalf("CWND %d below 4*MSS floor %d", got, bbrMinPipeCwndPackets*1452)
	}
	b.SetMaxDatagramSize(mss)

	// Exhaust pacing budget with a burst, then verify TimeUntilSend and HasPacingBudget
	// behave monotonically without panics, NaNs, or negative delays.
	for i := range 20 {
		b.OnPacketSent(clock.Now(), protocol.ByteCount(i)*mss, protocol.PacketNumber(i+1), mss, true)
	}
	nextSend := b.TimeUntilSend(20 * mss)
	if nextSend != 0 && nextSend < clock.Now() {
		t.Fatalf("TimeUntilSend returned timestamp in the past: %v < %v", nextSend, clock.Now())
	}
	if !b.HasPacingBudget(clock.Now()) {
		// Advance to nextSend and confirm budget becomes available monotonically.
		clock.Advance(nextSend.Sub(clock.Now()) + time.Millisecond)
		if !b.HasPacingBudget(clock.Now()) {
			t.Fatal("expected HasPacingBudget to be true after advancing past TimeUntilSend")
		}
	}

	// Verify app-limited low-rate samples do not poison btlBw.
	b.btlBwFilter.Reset(Bandwidth(10_000_000)*BytesPerSecond, 1)
	b.OnPacketSent(clock.Now(), 0, 100, mss, true) // bytesInFlight=0 < cwnd/2 => appLimited
	clock.Advance(500 * time.Millisecond)
	b.OnPacketAcked(100, mss, mss, clock.Now())
	if b.btlBwFilter.Best() < Bandwidth(10_000_000)*BytesPerSecond {
		t.Fatalf("app-limited sample lowered btlBw to %d", b.btlBwFilter.Best())
	}
}
