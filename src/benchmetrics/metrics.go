package benchmetrics

import (
	"encoding/csv"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
)

type Collector struct {
	mu            sync.Mutex
	Role          string // "sender", "receiver", or "relay"
	Mode          string // "direct" or "relay"
	Streams       int
	StartTime     time.Time
	HandshakeDone time.Time
	FirstByteTime time.Time

	// 1. Raw application payload bytes (excluding framing and transport headers)
	RawFileTxBytes atomic.Uint64
	RawFileRxBytes atomic.Uint64

	// 2. Application stream bytes (includes croc framing + payload, excludes QUIC/TLS/UDP headers)
	StreamTxBytes atomic.Uint64
	StreamRxBytes atomic.Uint64

	// 3. On-the-wire UDP socket bytes (includes QUIC header + TLS 1.3 + ACK + payload)
	WireUDPTxBytes   atomic.Uint64
	WireUDPRxBytes   atomic.Uint64
	WireUDPTxPackets atomic.Uint64
	WireUDPRxPackets atomic.Uint64

	// 4. Internal quic-go tracer metrics
	LostPackets atomic.Uint64
	MaxCWND     atomic.Uint64
	LastRTTUs   atomic.Int64

	// 5. Go runtime memory & GC baseline at transfer start
	StartNumGC      uint32
	StartPauseTotal uint64

	flushed atomic.Bool
	once    sync.Once
}

var (
	Global = &Collector{StartTime: time.Now()}
	fileMu sync.Mutex
)

// Reset initializes a new measurement session and records baseline GC statistics.
func Reset(mode string, streams int) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	Global = &Collector{
		Mode:            mode,
		Streams:         streams,
		StartTime:       time.Now(),
		StartNumGC:      ms.NumGC,
		StartPauseTotal: ms.PauseTotalNs,
	}
}

// ResetRelay initializes or resets the collector for a relay server session.
func ResetRelay(streams int) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	Global = &Collector{
		Role:            "relay",
		Mode:            "relay",
		Streams:         streams,
		StartTime:       time.Now(),
		StartNumGC:      ms.NumGC,
		StartPauseTotal: ms.PauseTotalNs,
	}
}

// MarkHandshakeDone records the timestamp when QUIC/ICE handshake and stream setup complete.
func MarkHandshakeDone() {
	Global.mu.Lock()
	if Global.HandshakeDone.IsZero() {
		Global.HandshakeDone = time.Now()
	}
	Global.mu.Unlock()
}

// MarkFirstByte records the timestamp of the first payload byte sent or received.
func MarkFirstByte() {
	Global.mu.Lock()
	if Global.FirstByteTime.IsZero() {
		Global.FirstByteTime = time.Now()
	}
	Global.mu.Unlock()
}

// UpdateRTT records the latest or smoothed QUIC round-trip time in microseconds.
func UpdateRTT(rtt time.Duration) {
	if rtt > 0 {
		Global.LastRTTUs.Store(rtt.Microseconds())
	}
}

// UpdateCWND updates the maximum observed QUIC congestion window in bytes using an atomic CAS loop.
func UpdateCWND(cwnd uint64) {
	for {
		cur := Global.MaxCWND.Load()
		if cwnd <= cur {
			return
		}
		if Global.MaxCWND.CompareAndSwap(cur, cwnd) {
			return
		}
	}
}

// AddLostPacket increments the cumulative QUIC lost packet counter.
func AddLostPacket() {
	Global.LostPackets.Add(1)
}

// RecordMetrics updates both RTT (preferring smoothed RTT over latest RTT) and maximum congestion window.
func RecordMetrics(smoothedRTT, latestRTT time.Duration, cwnd int) {
	if smoothedRTT > 0 {
		UpdateRTT(smoothedRTT)
	} else if latestRTT > 0 {
		UpdateRTT(latestRTT)
	}
	if cwnd > 0 {
		UpdateCWND(uint64(cwnd))
	}
}

// MeteredPacketConn wraps a generic net.PacketConn to count exact UDP wire bytes and packets.
type MeteredPacketConn struct {
	net.PacketConn
}

// meteredSyscallPacketConn wraps a non-UDPConn net.PacketConn that implements syscall.Conn.
type meteredSyscallPacketConn struct {
	MeteredPacketConn
	sc syscall.Conn
}

func (m *meteredSyscallPacketConn) SyscallConn() (syscall.RawConn, error) {
	if m.sc == nil {
		return nil, syscall.EINVAL
	}
	return m.sc.SyscallConn()
}

// MeteredUDPConn wraps a *net.UDPConn to count wire bytes and packets while
// preserving quic-go's OOBCapablePacketConn, batch reading, and buffer-sizing
// optimizations (ECN, DF, UDP GSO/GRO, and OS socket buffer tuning).
type MeteredUDPConn struct {
	MeteredPacketConn
	udp   *net.UDPConn
	batch *ipv4.PacketConn
}

// WrapPacketConn enables UDP wire metering when CROC_BENCH_CSV is set.
// When pc is a *net.UDPConn, it returns a *MeteredUDPConn that forwards buffer
// sizing, SyscallConn, OOB (ReadMsgUDP/WriteMsgUDP), and ReadBatch methods.
func WrapPacketConn(pc net.PacketConn) net.PacketConn {
	if os.Getenv("CROC_BENCH_CSV") == "" || pc == nil {
		return pc
	}
	if udpConn, ok := pc.(*net.UDPConn); ok {
		return &MeteredUDPConn{
			MeteredPacketConn: MeteredPacketConn{PacketConn: udpConn},
			udp:               udpConn,
			batch:             ipv4.NewPacketConn(udpConn),
		}
	}
	if sc, ok := pc.(syscall.Conn); ok {
		return &meteredSyscallPacketConn{
			MeteredPacketConn: MeteredPacketConn{PacketConn: pc},
			sc:                sc,
		}
	}
	return &MeteredPacketConn{PacketConn: pc}
}

func (m *MeteredPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := m.PacketConn.ReadFrom(p)
	if n > 0 {
		Global.WireUDPRxBytes.Add(uint64(n))
		Global.WireUDPRxPackets.Add(1)
	}
	return n, addr, err
}

func (m *MeteredPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := m.PacketConn.WriteTo(p, addr)
	if n > 0 {
		Global.WireUDPTxBytes.Add(uint64(n))
		Global.WireUDPTxPackets.Add(1)
	}
	return n, err
}

func (m *MeteredPacketConn) SetReadBuffer(bytes int) error {
	if c, ok := m.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return c.SetReadBuffer(bytes)
	}
	return nil
}

func (m *MeteredPacketConn) SetWriteBuffer(bytes int) error {
	if c, ok := m.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return c.SetWriteBuffer(bytes)
	}
	return nil
}

func (m *MeteredUDPConn) SyscallConn() (syscall.RawConn, error) {
	if m.udp == nil {
		return nil, syscall.EINVAL
	}
	return m.udp.SyscallConn()
}

func (m *MeteredUDPConn) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error) {
	if m.udp == nil {
		return 0, 0, 0, nil, syscall.EINVAL
	}
	n, oobn, flags, addr, err = m.udp.ReadMsgUDP(b, oob)
	if n > 0 {
		Global.WireUDPRxBytes.Add(uint64(n))
		Global.WireUDPRxPackets.Add(1)
	}
	return n, oobn, flags, addr, err
}

func (m *MeteredUDPConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error) {
	if m.udp == nil {
		return 0, 0, syscall.EINVAL
	}
	n, oobn, err = m.udp.WriteMsgUDP(b, oob, addr)
	written := n
	if err == nil && written == 0 && len(b) > 0 {
		written = len(b)
	}
	if written > 0 {
		Global.WireUDPTxBytes.Add(uint64(written))
		Global.WireUDPTxPackets.Add(1)
	}
	return n, oobn, err
}

func (m *MeteredUDPConn) ReadMsgUDPAddrPort(b, oob []byte) (n, oobn, flags int, addr netip.AddrPort, err error) {
	if m.udp == nil {
		return 0, 0, 0, netip.AddrPort{}, syscall.EINVAL
	}
	n, oobn, flags, addr, err = m.udp.ReadMsgUDPAddrPort(b, oob)
	if n > 0 {
		Global.WireUDPRxBytes.Add(uint64(n))
		Global.WireUDPRxPackets.Add(1)
	}
	return n, oobn, flags, addr, err
}

func (m *MeteredUDPConn) WriteMsgUDPAddrPort(b, oob []byte, addr netip.AddrPort) (n, oobn int, err error) {
	if m.udp == nil {
		return 0, 0, syscall.EINVAL
	}
	n, oobn, err = m.udp.WriteMsgUDPAddrPort(b, oob, addr)
	written := n
	if err == nil && written == 0 && len(b) > 0 {
		written = len(b)
	}
	if written > 0 {
		Global.WireUDPTxBytes.Add(uint64(written))
		Global.WireUDPTxPackets.Add(1)
	}
	return n, oobn, err
}

// ReadBatch forwards batched socket reads used by quic-go's OOB connection on
// Unix/Linux so received wire bytes and packets are still metered accurately.
func (m *MeteredUDPConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	if m.batch == nil {
		return 0, syscall.EINVAL
	}
	n, err := m.batch.ReadBatch(ms, flags)
	if n > 0 {
		var totalBytes uint64
		for i := range n {
			if ms[i].N > 0 {
				totalBytes += uint64(ms[i].N)
			}
		}
		if totalBytes > 0 {
			Global.WireUDPRxBytes.Add(totalBytes)
		}
		Global.WireUDPRxPackets.Add(uint64(n))
	}
	return n, err
}

// FlushCSV writes transfer, protocol overhead, and runtime resource metrics to CROC_BENCH_CSV.
func FlushCSV(role string) {
	path := os.Getenv("CROC_BENCH_CSV")
	if path == "" {
		return
	}
	c := Global
	c.once.Do(func() {
		writeCSVRow(c, path, role)
	})
}

// FlushRelaySession writes a CSV row for a completed relay session and resets
// session counters so the long-running relay is ready for subsequent sessions.
func FlushRelaySession() {
	path := os.Getenv("CROC_BENCH_CSV")
	if path == "" {
		return
	}
	c := Global
	if c == nil || c.Role != "relay" {
		return
	}
	if c.StreamRxBytes.Load() == 0 && c.StreamTxBytes.Load() == 0 {
		return
	}
	streams := c.Streams
	c.once.Do(func() {
		writeCSVRow(c, path, "relay")
	})
	ResetRelay(streams)
}

func writeCSVRow(c *Collector, path, role string) {
	if !c.flushed.CompareAndSwap(false, true) {
		return
	}
	end := time.Now()
	c.mu.Lock()
	startTime := c.StartTime
	if startTime.IsZero() {
		startTime = end
	}
	handshakeDone := c.HandshakeDone
	firstByteTime := c.FirstByteTime
	mode := c.Mode
	streams := c.Streams
	c.mu.Unlock()

	if role == "relay" && mode == "" {
		mode = "relay"
	}
	totalSec := end.Sub(startTime).Seconds()

	hsMs := float64(0)
	if !handshakeDone.IsZero() && !handshakeDone.Before(startTime) {
		hsMs = float64(handshakeDone.Sub(startTime).Microseconds()) / 1000.0
	}

	ttfbMs := float64(0)
	transferSec := totalSec
	if !firstByteTime.IsZero() && !firstByteTime.Before(startTime) {
		ttfbMs = float64(firstByteTime.Sub(startTime).Microseconds()) / 1000.0
		transferSec = end.Sub(firstByteTime).Seconds()
	}
	if transferSec <= 0 {
		transferSec = 0.0001
	}

	rawBytes := c.RawFileTxBytes.Load()
	wireBytes := c.WireUDPTxBytes.Load()
	if role == "receiver" {
		rawBytes = c.RawFileRxBytes.Load()
		wireBytes = c.WireUDPRxBytes.Load()
	} else if role == "relay" {
		rawBytes = c.RawFileRxBytes.Load()
		if rawBytes == 0 {
			rawBytes = max(c.StreamRxBytes.Load(), c.StreamTxBytes.Load())
		}
		wireBytes = max(c.WireUDPTxBytes.Load(), c.WireUDPRxBytes.Load())
	}

	goodputMBps := (float64(rawBytes) / (1024 * 1024)) / transferSec
	overheadPct := float64(0)
	if rawBytes > 0 && wireBytes >= rawBytes {
		overheadPct = (float64(wireBytes-rawBytes) / float64(rawBytes)) * 100.0
	}

	// Capture Go runtime memory footprint and GC overhead during the session.
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	gcCycles := ms.NumGC - c.StartNumGC
	gcPauseMs := float64(ms.PauseTotalNs-c.StartPauseTotal) / 1e6
	heapAllocMB := float64(ms.HeapAlloc) / (1024 * 1024)
	sysMemMB := float64(ms.Sys) / (1024 * 1024)

	fileMu.Lock()
	defer fileMu.Unlock()

	needHeader := false
	if st, err := os.Stat(path); os.IsNotExist(err) || (err == nil && st.Size() == 0) {
		needHeader = true
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	defer f.Close()

	w := csv.NewWriter(f)
	if needHeader {
		_ = w.Write([]string{
			"timestamp", "role", "mode", "streams",
			"handshake_ms", "ttfb_ms", "transfer_sec",
			"raw_file_bytes", "stream_bytes", "wire_udp_bytes",
			"goodput_MBps", "overhead_pct",
			"udp_tx_pkts", "udp_rx_pkts", "lost_pkts", "rtt_ms", "max_cwnd_bytes",
			"heap_alloc_MB", "sys_mem_MB", "gc_cycles", "gc_pause_ms",
		})
	}
	_ = w.Write([]string{
		end.Format(time.RFC3339),
		role,
		mode,
		fmt.Sprintf("%d", streams),
		fmt.Sprintf("%.2f", hsMs),
		fmt.Sprintf("%.2f", ttfbMs),
		fmt.Sprintf("%.4f", transferSec),
		fmt.Sprintf("%d", rawBytes),
		fmt.Sprintf("%d", c.StreamTxBytes.Load()+c.StreamRxBytes.Load()),
		fmt.Sprintf("%d", wireBytes),
		fmt.Sprintf("%.3f", goodputMBps),
		fmt.Sprintf("%.3f", overheadPct),
		fmt.Sprintf("%d", c.WireUDPTxPackets.Load()),
		fmt.Sprintf("%d", c.WireUDPRxPackets.Load()),
		fmt.Sprintf("%d", c.LostPackets.Load()),
		fmt.Sprintf("%.2f", float64(c.LastRTTUs.Load())/1000.0),
		fmt.Sprintf("%d", c.MaxCWND.Load()),
		fmt.Sprintf("%.2f", heapAllocMB),
		fmt.Sprintf("%.2f", sysMemMB),
		fmt.Sprintf("%d", gcCycles),
		fmt.Sprintf("%.2f", gcPauseMs),
	})
	w.Flush()
	_ = f.Sync()
}

// SetMode updates the actual committed transport route.
func SetMode(mode string) {
	Global.Mode = mode
}
