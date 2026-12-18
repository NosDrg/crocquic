package congestion

import (
	"math"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

type bbrMode uint8

const (
	bbrStartup bbrMode = iota
	bbrDrain
	bbrProbeBW
	bbrProbeRTT
)

const (
	// bbrHighGain is 2 / ln(2), used during Startup to double the sending rate
	// each round trip while probing for bottleneck bandwidth.
	bbrHighGain  = 2.885
	bbrDrainGain = 1.0 / bbrHighGain
	bbrCwndGain  = 2.0

	bbrMinPipeCwndPackets = 4
	bbrBtlBwFilterLen     = 10
	bbrMinRTTFilterLen    = 10 * time.Second
	bbrProbeRTTDuration   = 200 * time.Millisecond
	bbrFullBwThresh       = 1.25
	bbrFullBwRounds       = 3
	bbrInitialRTT         = 100 * time.Millisecond
	bbrMinPacingRate      = 4 * BytesPerSecond
	bbrMaxSentTrack       = 16384
)

var bbrPacingGainCycle = [8]float64{1.25, 0.75, 1, 1, 1, 1, 1, 1}

// bbrMaxFilter implements Kathleen Nichols' windowed maximum filter over
// packet-timed round trips in O(1) time and space.
type bbrMaxFilter struct {
	win       uint64
	estimates [3]struct {
		val   Bandwidth
		round uint64
	}
}

func newBBRMaxFilter(win uint64) bbrMaxFilter {
	return bbrMaxFilter{win: win}
}

func (f *bbrMaxFilter) Best() Bandwidth {
	return f.estimates[0].val
}

func (f *bbrMaxFilter) Reset(val Bandwidth, round uint64) {
	for i := range f.estimates {
		f.estimates[i].val = val
		f.estimates[i].round = round
	}
}

func (f *bbrMaxFilter) Update(val Bandwidth, round uint64) Bandwidth {
	if val == 0 {
		return f.estimates[0].val
	}
	if f.estimates[0].val == 0 || val >= f.estimates[0].val || round-f.estimates[2].round > f.win {
		f.Reset(val, round)
		return f.estimates[0].val
	}
	if val >= f.estimates[1].val {
		f.estimates[1].val, f.estimates[1].round = val, round
		f.estimates[2].val, f.estimates[2].round = val, round
	} else if val >= f.estimates[2].val {
		f.estimates[2].val, f.estimates[2].round = val, round
	}

	if round-f.estimates[0].round > f.win {
		f.estimates[0] = f.estimates[1]
		f.estimates[1] = f.estimates[2]
		f.estimates[2].val, f.estimates[2].round = val, round
		if round-f.estimates[0].round > f.win {
			f.estimates[0] = f.estimates[1]
			f.estimates[1] = f.estimates[2]
			f.estimates[2].val, f.estimates[2].round = val, round
		}
		return f.estimates[0].val
	}

	if f.estimates[1].round == f.estimates[0].round && round-f.estimates[2].round > f.win/4 {
		f.estimates[1].val, f.estimates[1].round = val, round
		f.estimates[2].val, f.estimates[2].round = val, round
		return f.estimates[0].val
	}
	if f.estimates[2].round == f.estimates[1].round && round-f.estimates[2].round > f.win/2 {
		f.estimates[2].val, f.estimates[2].round = val, round
	}
	return f.estimates[0].val
}

type bbrPacketSample struct {
	sentTime      monotime.Time
	delivered     protocol.ByteCount
	deliveredTime monotime.Time
	firstSentTime monotime.Time
	isAppLimited  bool
}

// bbrSender implements BBRv1 congestion control for QUIC.
type bbrSender struct {
	rttStats  *utils.RTTStats
	connStats *utils.ConnectionStats
	pacer     *pacer
	clock     Clock

	mode       bbrMode
	pacingGain float64
	cwndGain   float64

	btlBwFilter bbrMaxFilter
	minRTT      time.Duration
	minRTTStamp monotime.Time

	cwnd            protocol.ByteCount
	priorCwnd       protocol.ByteCount
	maxDatagramSize protocol.ByteCount

	// Delivery-rate accounting
	delivered          protocol.ByteCount
	deliveredTime      monotime.Time
	firstSentTime      monotime.Time
	nextRoundDelivered protocol.ByteCount
	roundCount         uint64
	appLimitedUntil    protocol.PacketNumber
	sentPackets        map[protocol.PacketNumber]bbrPacketSample

	largestSentPacket   protocol.PacketNumber
	largestAckedPacket  protocol.PacketNumber
	recoverySentPacket  protocol.PacketNumber
	inPacketConservMode bool
	lossInRound         bool

	// Startup full-bandwidth detection
	filledPipe  bool
	fullBw      Bandwidth
	fullBwCount uint64

	// ProbeBW cycle state
	cycleIndex int
	cycleStamp monotime.Time

	// ProbeRTT state
	probeRTTDoneStamp monotime.Time

	lastState qlog.CongestionState
	qlogger   qlogwriter.Recorder
}

var (
	_ SendAlgorithm               = &bbrSender{}
	_ SendAlgorithmWithDebugInfos = &bbrSender{}
)

// NewBBRSender creates a new BBRv1 congestion controller.
func NewBBRSender(
	clock Clock,
	rttStats *utils.RTTStats,
	connStats *utils.ConnectionStats,
	initialMaxDatagramSize protocol.ByteCount,
	qlogger qlogwriter.Recorder,
) *bbrSender {
	if initialMaxDatagramSize == 0 {
		initialMaxDatagramSize = protocol.InitialPacketSize
	}
	initCwnd := initialCongestionWindow * initialMaxDatagramSize
	b := &bbrSender{
		rttStats:           rttStats,
		connStats:          connStats,
		pacer:              newPacer(),
		clock:              clock,
		mode:               bbrStartup,
		pacingGain:         bbrHighGain,
		cwndGain:           bbrHighGain,
		btlBwFilter:        newBBRMaxFilter(bbrBtlBwFilterLen),
		cwnd:               initCwnd,
		priorCwnd:          initCwnd,
		maxDatagramSize:    initialMaxDatagramSize,
		sentPackets:        make(map[protocol.PacketNumber]bbrPacketSample, 128),
		largestSentPacket:  protocol.InvalidPacketNumber,
		largestAckedPacket: protocol.InvalidPacketNumber,
		recoverySentPacket: protocol.InvalidPacketNumber,
		qlogger:            qlogger,
	}
	b.pacer.SetMaxDatagramSize(initialMaxDatagramSize)
	if b.connStats != nil {
		b.connStats.CongestionWindow.Store(uint64(b.cwnd))
	}
	if b.qlogger != nil {
		b.lastState = qlog.CongestionStateSlowStart
		b.qlogger.RecordEvent(qlog.CongestionStateUpdated{
			State: qlog.CongestionStateSlowStart,
		})
	}
	return b
}

func (b *bbrSender) minCongestionWindow() protocol.ByteCount {
	return bbrMinPipeCwndPackets * b.maxDatagramSize
}

func (b *bbrSender) maxCongestionWindow() protocol.ByteCount {
	return protocol.MaxCongestionWindowPackets * b.maxDatagramSize
}

func (b *bbrSender) bdp() protocol.ByteCount {
	bw := b.btlBwFilter.Best()
	rtt := b.effectiveMinRTT()
	if bw == 0 || rtt <= 0 {
		return b.cwnd
	}
	bytesPerSec := float64(bw) / float64(BytesPerSecond)
	raw := bytesPerSec * rtt.Seconds()
	if math.IsNaN(raw) || math.IsInf(raw, 0) || raw <= 0 {
		return b.minCongestionWindow()
	}
	maxCwnd := float64(b.maxCongestionWindow())
	if raw > maxCwnd {
		raw = maxCwnd
	}
	return protocol.ByteCount(raw)
}

func (b *bbrSender) targetCWND(gain float64) protocol.ByteCount {
	bw := b.btlBwFilter.Best()
	rtt := b.effectiveMinRTT()
	if bw == 0 || rtt <= 0 {
		return max(b.cwnd, b.minCongestionWindow())
	}
	bytesPerSec := float64(bw) / float64(BytesPerSecond)
	raw := bytesPerSec*rtt.Seconds()*gain + float64(3*b.maxDatagramSize)
	if math.IsNaN(raw) || math.IsInf(raw, 0) || raw <= 0 {
		return b.minCongestionWindow()
	}
	maxCwnd := float64(b.maxCongestionWindow())
	if raw > maxCwnd {
		raw = maxCwnd
	}
	return max(b.minCongestionWindow(), protocol.ByteCount(raw))
}

func (b *bbrSender) effectiveMinRTT() time.Duration {
	if b.minRTT > 0 {
		return b.minRTT
	}
	if b.rttStats != nil {
		if rtt := b.rttStats.MinRTT(); rtt > 0 {
			return rtt
		}
		if rtt := b.rttStats.SmoothedRTT(); rtt > 0 {
			return rtt
		}
	}
	return bbrInitialRTT
}

func (b *bbrSender) pacingRate() Bandwidth {
	gain := b.pacingGain
	if gain <= 0 || math.IsNaN(gain) || math.IsInf(gain, 0) {
		gain = 1.0
	}
	var rateFloat float64
	if bw := b.btlBwFilter.Best(); bw > 0 {
		rateFloat = float64(bw) * gain
	} else {
		rtt := b.effectiveMinRTT()
		if rtt <= 0 {
			rtt = bbrInitialRTT
		}
		base := BandwidthFromDelta(max(b.cwnd, b.minCongestionWindow()), rtt)
		rateFloat = float64(base) * bbrHighGain
	}
	if math.IsNaN(rateFloat) || math.IsInf(rateFloat, 0) || rateFloat < float64(bbrMinPacingRate) {
		return bbrMinPacingRate
	}
	const maxRate = float64(math.MaxInt64)
	if rateFloat > maxRate {
		return Bandwidth(maxRate)
	}
	return Bandwidth(rateFloat)
}

func (b *bbrSender) TimeUntilSend(_ protocol.ByteCount) monotime.Time {
	return b.pacer.TimeUntilSend(b.pacingRate())
}

func (b *bbrSender) HasPacingBudget(now monotime.Time) bool {
	return b.pacer.Budget(now, b.pacingRate()) >= b.maxDatagramSize
}

func (b *bbrSender) CanSend(bytesInFlight protocol.ByteCount) bool {
	return bytesInFlight < b.GetCongestionWindow()
}

func (b *bbrSender) GetCongestionWindow() protocol.ByteCount {
	return max(b.cwnd, b.minCongestionWindow())
}

func (b *bbrSender) InSlowStart() bool {
	return b.mode == bbrStartup
}

func (b *bbrSender) InRecovery() bool {
	return b.inPacketConservMode &&
		b.recoverySentPacket != protocol.InvalidPacketNumber &&
		(b.largestAckedPacket == protocol.InvalidPacketNumber || b.largestAckedPacket <= b.recoverySentPacket)
}

func (b *bbrSender) MaybeExitSlowStart() {
	// BBR exits Startup via bandwidth-plateau detection in checkFullPipe.
}

func (b *bbrSender) isAppLimited() bool {
	return b.appLimitedUntil != 0 &&
		(b.largestAckedPacket == protocol.InvalidPacketNumber || b.largestAckedPacket < b.appLimitedUntil)
}

func (b *bbrSender) OnPacketSent(
	sentTime monotime.Time,
	bytesInFlight protocol.ByteCount,
	packetNumber protocol.PacketNumber,
	bytes protocol.ByteCount,
	isRetransmittable bool,
) {
	b.pacer.SentPacket(sentTime, bytes, b.pacingRate())
	if !isRetransmittable {
		return
	}
	if bytesInFlight == 0 {
		b.firstSentTime = sentTime
		b.deliveredTime = sentTime
	}
	b.largestSentPacket = max(b.largestSentPacket, packetNumber)

	// Mark app-limited when the application is not saturating CWND.
	if bytesInFlight+bytes < b.GetCongestionWindow()/2 {
		b.appLimitedUntil = max(b.appLimitedUntil, b.largestSentPacket)
	}

	if len(b.sentPackets) >= bbrMaxSentTrack {
		b.pruneSentPackets()
	}
	b.sentPackets[packetNumber] = bbrPacketSample{
		sentTime:      sentTime,
		delivered:     b.delivered,
		deliveredTime: b.deliveredTime,
		firstSentTime: b.firstSentTime,
		isAppLimited:  b.isAppLimited(),
	}
}

func (b *bbrSender) pruneSentPackets() {
	cutoff := b.largestAckedPacket
	if cutoff == protocol.InvalidPacketNumber {
		return
	}
	for pn := range b.sentPackets {
		if pn <= cutoff {
			delete(b.sentPackets, pn)
		}
	}
}

func (b *bbrSender) OnPacketAcked(
	ackedPacketNumber protocol.PacketNumber,
	ackedBytes protocol.ByteCount,
	priorInFlight protocol.ByteCount,
	eventTime monotime.Time,
) {
	b.largestAckedPacket = max(b.largestAckedPacket, ackedPacketNumber)
	b.delivered += ackedBytes
	b.deliveredTime = eventTime

	if b.appLimitedUntil != 0 && ackedPacketNumber >= b.appLimitedUntil {
		b.appLimitedUntil = 0
	}

	sample, hasSample := b.sentPackets[ackedPacketNumber]
	if hasSample {
		delete(b.sentPackets, ackedPacketNumber)
	}

	// Update packet-timed round trips and delivery rate.
	roundStart := false
	minRTTExpired := !b.minRTTStamp.IsZero() && eventTime.Sub(b.minRTTStamp) > bbrMinRTTFilterLen
	if hasSample {
		if sample.delivered >= b.nextRoundDelivered {
			b.nextRoundDelivered = b.delivered
			b.roundCount++
			roundStart = true
		}

		var sendElapsed, ackElapsed time.Duration
		if !sample.firstSentTime.IsZero() && sample.sentTime >= sample.firstSentTime {
			sendElapsed = sample.sentTime.Sub(sample.firstSentTime)
		}
		if !sample.deliveredTime.IsZero() && eventTime >= sample.deliveredTime {
			ackElapsed = eventTime.Sub(sample.deliveredTime)
		}
		interval := max(sendElapsed, ackElapsed)
		if interval > 0 && b.delivered > sample.delivered {
			deliveryRate := BandwidthFromDelta(b.delivered-sample.delivered, interval)
			if !sample.isAppLimited || deliveryRate >= b.btlBwFilter.Best() {
				b.btlBwFilter.Update(deliveryRate, b.roundCount)
			}
		}

		if rtt := eventTime.Sub(sample.sentTime); rtt > 0 {
			b.updateMinRTT(rtt, eventTime, minRTTExpired)
		}
	} else if b.rttStats != nil {
		if rtt := b.rttStats.LatestRTT(); rtt > 0 {
			b.updateMinRTT(rtt, eventTime, minRTTExpired)
		}
	}

	bytesInFlight := protocol.ByteCount(0)
	if priorInFlight > ackedBytes {
		bytesInFlight = priorInFlight - ackedBytes
	}

	// Exit recovery once we have ACKed past the packet sent at loss onset.
	if b.inPacketConservMode && b.recoverySentPacket != protocol.InvalidPacketNumber &&
		b.largestAckedPacket > b.recoverySentPacket {
		b.inPacketConservMode = false
		if b.priorCwnd > b.cwnd {
			b.cwnd = b.priorCwnd
		}
	}

	// Advance BBR state machine.
	switch b.mode {
	case bbrStartup:
		if roundStart {
			b.checkFullPipe()
			b.lossInRound = false
		}
		if b.filledPipe {
			b.enterDrain()
		}
	case bbrDrain:
		if roundStart {
			b.lossInRound = false
		}
		if bytesInFlight <= b.bdp() {
			b.enterProbeBW(eventTime)
		}
	case bbrProbeBW:
		b.updateProbeBWCycle(eventTime, priorInFlight)
		if roundStart {
			b.lossInRound = false
		}
	case bbrProbeRTT:
		if roundStart {
			b.lossInRound = false
		}
		b.checkProbeRTTDone(eventTime, bytesInFlight)
	}

	// Trigger ProbeRTT if minRTT has expired.
	if b.mode != bbrProbeRTT && minRTTExpired {
		b.enterProbeRTT()
	}

	b.updateCWND(ackedBytes, bytesInFlight)
	b.storeCWND()
	b.updateQlogState()
}

func (b *bbrSender) updateMinRTT(rtt time.Duration, now monotime.Time, expired bool) {
	if rtt <= 0 {
		return
	}
	if b.minRTT == 0 || rtt <= b.minRTT || expired {
		b.minRTT = rtt
		b.minRTTStamp = now
	}
}

func (b *bbrSender) checkFullPipe() {
	if b.filledPipe || b.isAppLimited() {
		return
	}
	bw := b.btlBwFilter.Best()
	if bw == 0 {
		return
	}
	if float64(bw) >= float64(b.fullBw)*bbrFullBwThresh {
		b.fullBw = bw
		b.fullBwCount = 0
		return
	}
	b.fullBwCount++
	if b.fullBwCount >= bbrFullBwRounds {
		b.filledPipe = true
	}
}

func (b *bbrSender) enterDrain() {
	b.mode = bbrDrain
	b.pacingGain = bbrDrainGain
	b.cwndGain = bbrHighGain
}

func (b *bbrSender) enterProbeBW(now monotime.Time) {
	b.mode = bbrProbeBW
	b.pacingGain = 1.0
	b.cwndGain = bbrCwndGain
	b.cycleIndex = 0
	b.cycleStamp = now
	b.pacingGain = bbrPacingGainCycle[b.cycleIndex]
}

func (b *bbrSender) updateProbeBWCycle(now monotime.Time, priorInFlight protocol.ByteCount) {
	if b.cycleStamp.IsZero() {
		b.cycleStamp = now
		return
	}
	advance := now.Sub(b.cycleStamp) > b.effectiveMinRTT()
	if b.pacingGain > 1.0 {
		advance = advance && (b.lossInRound || priorInFlight >= b.targetCWND(b.pacingGain))
	} else if b.pacingGain < 1.0 {
		advance = advance || priorInFlight <= b.bdp()
	}
	if advance {
		b.cycleIndex = (b.cycleIndex + 1) % len(bbrPacingGainCycle)
		b.cycleStamp = now
		b.pacingGain = bbrPacingGainCycle[b.cycleIndex]
	}
}

func (b *bbrSender) enterProbeRTT() {
	b.mode = bbrProbeRTT
	b.pacingGain = 1.0
	b.cwndGain = 1.0
	if b.cwnd > b.priorCwnd {
		b.priorCwnd = b.cwnd
	}
	b.probeRTTDoneStamp = 0
}

func (b *bbrSender) checkProbeRTTDone(now monotime.Time, bytesInFlight protocol.ByteCount) {
	minCwnd := b.minCongestionWindow()
	if b.probeRTTDoneStamp.IsZero() {
		if bytesInFlight <= minCwnd {
			b.probeRTTDoneStamp = now.Add(bbrProbeRTTDuration)
		}
		return
	}
	if now >= b.probeRTTDoneStamp {
		b.minRTTStamp = now
		if b.priorCwnd > b.cwnd {
			b.cwnd = b.priorCwnd
		}
		if b.filledPipe {
			b.enterProbeBW(now)
		} else {
			b.mode = bbrStartup
			b.pacingGain = bbrHighGain
			b.cwndGain = bbrHighGain
		}
	}
}

func (b *bbrSender) updateCWND(ackedBytes, bytesInFlight protocol.ByteCount) {
	if b.mode == bbrProbeRTT {
		b.cwnd = min(b.cwnd, b.minCongestionWindow())
		b.cwnd = max(b.cwnd, b.minCongestionWindow())
		return
	}

	target := b.targetCWND(b.cwndGain)
	if b.filledPipe {
		b.cwnd = min(b.cwnd+ackedBytes, target)
	} else if b.cwnd < target || b.delivered < initialCongestionWindow*b.maxDatagramSize {
		b.cwnd += ackedBytes
	}

	if b.inPacketConservMode {
		// Packet conservation during loss recovery: keep CWND at least
		// bytesInFlight + ackedBytes, bounded above minCongestionWindow.
		b.cwnd = max(b.cwnd, bytesInFlight+ackedBytes)
	}

	b.cwnd = max(b.cwnd, b.minCongestionWindow())
	b.cwnd = min(b.cwnd, b.maxCongestionWindow())
}

func (b *bbrSender) OnCongestionEvent(packetNumber protocol.PacketNumber, lostBytes, priorInFlight protocol.ByteCount) {
	if b.connStats != nil {
		b.connStats.PacketsLost.Add(1)
		b.connStats.BytesLost.Add(uint64(lostBytes))
	}
	delete(b.sentPackets, packetNumber)
	b.lossInRound = true

	if b.recoverySentPacket != protocol.InvalidPacketNumber && packetNumber <= b.recoverySentPacket {
		return
	}

	// BBRv1 does not multiplicatively halve CWND on isolated random loss;
	// it saves priorCwnd and applies mild packet conservation while keeping
	// CWND anchored near BDP.
	if !b.inPacketConservMode {
		b.priorCwnd = max(b.priorCwnd, b.cwnd)
		b.inPacketConservMode = true
	}
	b.recoverySentPacket = b.largestSentPacket

	floor := b.minCongestionWindow()
	if b.btlBwFilter.Best() > 0 {
		floor = max(floor, b.bdp())
	}
	if b.cwnd > lostBytes {
		b.cwnd = max(floor, b.cwnd-lostBytes)
	} else {
		b.cwnd = floor
	}
	b.storeCWND()
	b.updateQlogState()
}

func (b *bbrSender) OnSpuriousLoss(_ protocol.PacketNumber) {
	if b.inPacketConservMode && b.priorCwnd > b.cwnd {
		b.cwnd = b.priorCwnd
		b.inPacketConservMode = false
		b.storeCWND()
		b.updateQlogState()
	}
}

func (b *bbrSender) OnRetransmissionTimeout(packetsRetransmitted bool) {
	if !packetsRetransmitted {
		return
	}
	b.inPacketConservMode = false
	b.recoverySentPacket = protocol.InvalidPacketNumber
	b.filledPipe = false
	b.fullBw = 0
	b.fullBwCount = 0
	b.mode = bbrStartup
	b.pacingGain = bbrHighGain
	b.cwndGain = bbrHighGain
	b.cwnd = b.minCongestionWindow()
	b.storeCWND()
	b.updateQlogState()
}

func (b *bbrSender) SetMaxDatagramSize(s protocol.ByteCount) {
	if s == 0 {
		return
	}
	cwndIsMin := b.cwnd == b.minCongestionWindow()
	b.maxDatagramSize = s
	if cwndIsMin || b.cwnd < b.minCongestionWindow() {
		b.cwnd = b.minCongestionWindow()
		b.storeCWND()
	}
	b.pacer.SetMaxDatagramSize(s)
}

func (b *bbrSender) storeCWND() {
	if b.connStats != nil {
		b.connStats.CongestionWindow.Store(uint64(b.GetCongestionWindow()))
	}
}

func (b *bbrSender) updateQlogState() {
	if b.qlogger == nil {
		return
	}
	var state qlog.CongestionState
	switch {
	case b.InRecovery():
		state = qlog.CongestionStateRecovery
	case b.mode == bbrStartup:
		state = qlog.CongestionStateSlowStart
	default:
		state = qlog.CongestionStateCongestionAvoidance
	}
	if state == b.lastState {
		return
	}
	b.qlogger.RecordEvent(qlog.CongestionStateUpdated{State: state})
	b.lastState = state
}
