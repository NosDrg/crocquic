package benchmetrics

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"testing"
	"time"
)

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
