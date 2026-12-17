package benchmetrics

import (
	"encoding/csv"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
)

var _ quic.OOBCapablePacketConn = (*MeteredUDPConn)(nil)

func TestBenchmetricsTelemetryAndCSVSchema(t *testing.T) {
	csvPath := filepath.Join(t.TempDir(), "bench.csv")
	t.Setenv("CROC_BENCH_CSV", csvPath)

	Reset("direct", 4)
	MarkHandshakeDone()
	MarkFirstByte()

	Global.RawFileTxBytes.Add(1024 * 1024)
	Global.StreamTxBytes.Add(1024*1024 + 512)
	Global.WireUDPTxBytes.Add(1024*1024 + 4096)
	Global.WireUDPTxPackets.Add(800)
	Global.WireUDPRxPackets.Add(400)

	RecordMetrics(25*time.Millisecond, 30*time.Millisecond, 65536)
	RecordMetrics(20*time.Millisecond, 22*time.Millisecond, 131072)
	RecordMetrics(22*time.Millisecond, 24*time.Millisecond, 98304)
	AddLostPacket()
	AddLostPacket()

	FlushCSV("sender")

	ResetRelay(4)
	MarkHandshakeDone()
	MarkFirstByte()
	Global.StreamRxBytes.Add(512 * 1024)
	Global.StreamTxBytes.Add(512 * 1024)
	Global.WireUDPRxBytes.Add(520 * 1024)
	Global.WireUDPTxBytes.Add(520 * 1024)
	Global.WireUDPRxPackets.Add(450)
	Global.WireUDPTxPackets.Add(450)
	RecordMetrics(120*time.Millisecond, 125*time.Millisecond, 262144)
	AddLostPacket()
	FlushRelaySession()

	f, err := os.Open(csvPath)
	if err != nil {
		t.Fatalf("open bench CSV: %v", err)
	}
	defer f.Close()

	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatalf("read bench CSV: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("expected header + 2 rows, got %d rows", len(rows))
	}

	wantHeader := []string{
		"timestamp", "role", "mode", "streams",
		"handshake_ms", "ttfb_ms", "transfer_sec",
		"raw_file_bytes", "stream_bytes", "wire_udp_bytes",
		"goodput_MBps", "overhead_pct",
		"udp_tx_pkts", "udp_rx_pkts", "lost_pkts", "rtt_ms", "max_cwnd_bytes",
		"heap_alloc_MB", "sys_mem_MB", "gc_cycles", "gc_pause_ms",
	}
	if len(rows[0]) != len(wantHeader) {
		t.Fatalf("header column count = %d, want %d", len(rows[0]), len(wantHeader))
	}
	for i, col := range wantHeader {
		if rows[0][i] != col {
			t.Fatalf("header[%d] = %q, want %q", i, rows[0][i], col)
		}
	}

	// Verify sender row telemetry values: lost_pkts (index 14), rtt_ms (index 15), max_cwnd_bytes (index 16)
	senderRow := rows[1]
	if senderRow[1] != "sender" || senderRow[2] != "direct" {
		t.Fatalf("unexpected sender role/mode: %v", senderRow[:4])
	}
	if senderRow[14] != "2" {
		t.Fatalf("sender lost_pkts = %q, want 2", senderRow[14])
	}
	if senderRow[15] != "22.00" {
		t.Fatalf("sender rtt_ms = %q, want 22.00", senderRow[15])
	}
	if senderRow[16] != "131072" {
		t.Fatalf("sender max_cwnd_bytes = %q, want 131072", senderRow[16])
	}

	// Verify relay row telemetry values
	relayRow := rows[2]
	if relayRow[1] != "relay" || relayRow[2] != "relay" {
		t.Fatalf("unexpected relay role/mode: %v", relayRow[:4])
	}
	if relayRow[14] != "1" {
		t.Fatalf("relay lost_pkts = %q, want 1", relayRow[14])
	}
	if relayRow[15] != "120.00" {
		t.Fatalf("relay rtt_ms = %q, want 120.00", relayRow[15])
	}
	if relayRow[16] != "262144" {
		t.Fatalf("relay max_cwnd_bytes = %q, want 262144", relayRow[16])
	}
}

type stubPacketConn struct{}

func (stubPacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, nil }
func (stubPacketConn) WriteTo([]byte, net.Addr) (int, error)  { return 0, nil }
func (stubPacketConn) Close() error                           { return nil }
func (stubPacketConn) LocalAddr() net.Addr                    { return &net.UDPAddr{} }
func (stubPacketConn) SetDeadline(time.Time) error            { return nil }
func (stubPacketConn) SetReadDeadline(time.Time) error        { return nil }
func (stubPacketConn) SetWriteDeadline(time.Time) error       { return nil }

func TestWrapPacketConnUDPConnCapabilitiesAndMetering(t *testing.T) {
	t.Setenv("CROC_BENCH_CSV", filepath.Join(t.TempDir(), "udp_bench.csv"))
	Reset("local", 1)

	rawA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp A: %v", err)
	}
	defer rawA.Close()

	rawB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp B: %v", err)
	}
	defer rawB.Close()

	wrappedA := WrapPacketConn(rawA)
	wrappedB := WrapPacketConn(rawB)

	oobA, ok := wrappedA.(quic.OOBCapablePacketConn)
	if !ok {
		t.Fatalf("wrapped *net.UDPConn does not satisfy quic.OOBCapablePacketConn: %T", wrappedA)
	}
	oobB, ok := wrappedB.(quic.OOBCapablePacketConn)
	if !ok {
		t.Fatalf("wrapped *net.UDPConn does not satisfy quic.OOBCapablePacketConn: %T", wrappedB)
	}

	// Verify buffer sizing and SyscallConn forwarding succeed on a real *net.UDPConn.
	if err := oobA.SetReadBuffer(256 * 1024); err != nil {
		t.Fatalf("SetReadBuffer failed: %v", err)
	}
	if err := wrappedA.(interface{ SetWriteBuffer(int) error }).SetWriteBuffer(256 * 1024); err != nil {
		t.Fatalf("SetWriteBuffer failed: %v", err)
	}
	if sc, err := oobA.SyscallConn(); err != nil || sc == nil {
		t.Fatalf("SyscallConn failed: sc=%v err=%v", sc, err)
	}

	// 1. Verify standard ReadFrom / WriteTo metering.
	payload1 := []byte("hello-readfrom-writeto")
	if _, err := wrappedA.WriteTo(payload1, rawB.LocalAddr()); err != nil {
		t.Fatalf("WriteTo failed: %v", err)
	}
	buf := make([]byte, 128)
	_ = wrappedB.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := wrappedB.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom failed: %v", err)
	}
	if string(buf[:n]) != string(payload1) {
		t.Fatalf("ReadFrom payload = %q, want %q", buf[:n], payload1)
	}

	// 2. Verify OOB ReadMsgUDP / WriteMsgUDP metering.
	payload2 := []byte("hello-readmsgudp-writemsgudp")
	if _, _, err := oobA.WriteMsgUDP(payload2, nil, rawB.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("WriteMsgUDP failed: %v", err)
	}
	oobBuf := make([]byte, 128)
	_ = oobB.SetReadDeadline(time.Now().Add(2 * time.Second))
	n2, _, _, _, err := oobB.ReadMsgUDP(buf, oobBuf)
	if err != nil {
		t.Fatalf("ReadMsgUDP failed: %v", err)
	}
	if string(buf[:n2]) != string(payload2) {
		t.Fatalf("ReadMsgUDP payload = %q, want %q", buf[:n2], payload2)
	}

	wantBytes := uint64(len(payload1) + len(payload2))
	if got := Global.WireUDPTxPackets.Load(); got != 2 {
		t.Fatalf("WireUDPTxPackets = %d, want 2", got)
	}
	if got := Global.WireUDPRxPackets.Load(); got != 2 {
		t.Fatalf("WireUDPRxPackets = %d, want 2", got)
	}
	if got := Global.WireUDPTxBytes.Load(); got != wantBytes {
		t.Fatalf("WireUDPTxBytes = %d, want %d", got, wantBytes)
	}
	if got := Global.WireUDPRxBytes.Load(); got != wantBytes {
		t.Fatalf("WireUDPRxBytes = %d, want %d", got, wantBytes)
	}

	// 3. Verify non-UDPConn wrapper does not falsely claim OOBCapablePacketConn or syscall.Conn.
	nonUDP := WrapPacketConn(stubPacketConn{})
	if _, ok := nonUDP.(quic.OOBCapablePacketConn); ok {
		t.Fatalf("non-UDP PacketConn falsely satisfies quic.OOBCapablePacketConn: %T", nonUDP)
	}
	if _, ok := nonUDP.(syscall.Conn); ok {
		t.Fatalf("non-syscall PacketConn falsely satisfies syscall.Conn: %T", nonUDP)
	}
}
