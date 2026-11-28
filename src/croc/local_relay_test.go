package croc

import (
	"context"
	"encoding/csv"
	"errors"
	"github.com/schollz/croc/v11/src/benchmetrics"
	"github.com/schollz/croc/v11/src/testutil"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/schollz/croc/v11/src/relay"
)

type reservedTestListener struct {
	port   int
	closed atomic.Bool
}

func (l *reservedTestListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (l *reservedTestListener) Addr() net.Addr            { return &net.UDPAddr{Port: l.port} }
func (l *reservedTestListener) Close() error              { l.closed.Store(true); return nil }

func TestLocalRelayReservationSkipsBusyPortsAndHoldsSockets(t *testing.T) {
	var held []*reservedTestListener
	listen := func(_ context.Context, network, address string) (net.Listener, error) {
		if network != "quic" || !strings.HasPrefix(address, ":") {
			t.Fatalf("reservation must use wildcard stream listeners: %s %s", network, address)
		}
		for _, listener := range held {
			if listener.closed.Load() {
				t.Fatal("reservation closed a selected socket before handoff")
			}
		}
		port, _ := strconv.Atoi(strings.TrimPrefix(address, ":"))
		if port == 30000 || port == 30002 {
			return nil, &net.OpError{Op: "listen", Net: network, Err: syscall.EADDRINUSE}
		}
		listener := &reservedTestListener{port: port}
		held = append(held, listener)
		return listener, nil
	}
	listeners, err := reserveLocalRelayListeners(t.Context(), 30000, 3, listen)
	if err != nil {
		t.Fatal(err)
	}
	var ports []int
	for _, listener := range listeners {
		ports = append(ports, listener.Addr().(*net.UDPAddr).Port)
		listener.Close()
	}
	if !slices.Equal(ports, []int{30001, 30003, 30004}) {
		t.Fatalf("reserved ports = %v", ports)
	}
}

func TestLocalRelayReservationFailureClosesPartialReservations(t *testing.T) {
	for _, cause := range []string{"busy range", "port range boundary", "cancellation"} {
		t.Run(cause, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var held []*reservedTestListener
			calls := 0
			listen := func(_ context.Context, _ string, address string) (net.Listener, error) {
				calls++
				if cause == "busy range" && calls > 1 {
					return nil, syscall.EADDRINUSE
				}
				_, port, err := net.SplitHostPort(address)
				if err != nil {
					t.Fatal(err)
				}
				portNumber, _ := strconv.Atoi(port)
				listener := &reservedTestListener{port: portNumber}
				held = append(held, listener)
				if cause == "cancellation" {
					cancel()
				}
				return listener, nil
			}
			firstPort := 30000
			if cause == "port range boundary" {
				firstPort = 65535
			}
			listeners, err := reserveLocalRelayListeners(ctx, firstPort, 2, listen)
			if err == nil || len(listeners) != 0 || len(held) == 0 {
				t.Fatalf("failed reservation = %v, %v; held = %d", listeners, err, len(held))
			}
			if cause == "cancellation" && !errors.Is(err, context.Canceled) {
				t.Fatalf("cancellation error = %v", err)
			}
			if cause == "busy range" && (calls != 200 || !errors.Is(err, syscall.EADDRINUSE)) {
				t.Fatalf("busy range: calls = %d, error = %v", calls, err)
			}
			if cause == "port range boundary" && calls != 1 {
				t.Fatalf("tried %d ports past port-number boundary", calls)
			}
			for _, listener := range held {
				if !listener.closed.Load() {
					t.Fatal("failed reservation leaked a socket")
				}
			}
		})
	}
}

func TestLocalRelayStartupServesReservedPortsAndCancelsGroup(t *testing.T) {
	firstPort := freeConsecutiveTestPorts(t, 3)[0]
	busy, err := testutil.Listen("quic", net.JoinHostPort("127.0.0.1", firstPort))
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	c := &Client{
		Options: Options{RelayPorts: []string{firstPort, "unused"}, RelayPassword: "pass123"},
		stop:    newStop(t.Context()),
	}
	defer c.stop.Cancel()
	if err := c.setupLocalRelay(); err != nil {
		t.Fatal(err)
	}
	ports := append([]string(nil), c.Options.RelayPorts...)
	if slices.Contains(ports, firstPort) {
		t.Fatal("local relay selected an existing loopback listener's port")
	}
	waitForRelayPorts(t, ports)
	controlAddress := net.JoinHostPort("127.0.0.1", c.localRelayPort)
	control, banner, _, err := relay.ConnectToRelay(controlAddress, "pass123", "reserved-local-control")
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	if banner != strings.Join(ports[1:], ",") {
		t.Fatalf("advertised ports = %q; reserved = %v", banner, ports)
	}
	for _, port := range ports {
		if err := relay.PingServer(net.JoinHostPort("127.0.0.1", port)); err != nil {
			t.Fatalf("reserved port %s is not serving: %v", port, err)
		}
	}
	c.stop.Cancel()
	waitForLocalRelayPortsReleased(t, ports)
}

func TestLocalRelayStartupWorkerFailureClosesGroup(t *testing.T) {
	c := &Client{
		Options: Options{RelayPorts: []string{freeConsecutiveTestPorts(t, 2)[0], "unused"}},
		stop:    newStop(t.Context()),
	}
	defer c.stop.Cancel()
	started := make(chan net.Listener, 2)
	fail := make(chan struct{})
	cancelled := make(chan struct{})
	var calls atomic.Int32
	c.stop.customRun = true
	c.stop.run = func(ctx context.Context, _ string, listener net.Listener, _ string, _ ...string) error {
		first := calls.Add(1) == 1
		started <- listener
		if first {
			select {
			case <-fail:
				return errors.New("injected relay worker failure")
			case <-ctx.Done():
				return nil
			}
		}
		<-ctx.Done()
		close(cancelled)
		return nil
	}
	if err := c.setupLocalRelay(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("relay workers did not receive reserved listeners")
		}
	}
	close(fail)
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("failed relay worker did not cancel its sibling")
	}
	waitForLocalRelayPortsReleased(t, c.Options.RelayPorts)
}

func TestLocalRelayStartupRejectsInvalidPorts(t *testing.T) {
	for _, ports := range [][]string{nil, {"invalid"}, {"0"}, {"65536"}} {
		c := &Client{Options: Options{RelayPorts: ports}, stop: newStop(t.Context())}
		if err := c.setupLocalRelay(); err == nil {
			t.Fatalf("invalid local ports accepted: %v", ports)
		}
		c.stop.Cancel()
	}
}

func waitForLocalRelayPortsReleased(t *testing.T, ports []string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for _, port := range ports {
		for {
			listener, err := testutil.Listen("quic", net.JoinHostPort("", port))
			if err == nil {
				listener.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("local relay leaked port %s: %v", port, err)
			}
			time.Sleep(time.Millisecond)
		}
	}
}

func TestLocalOneHopDirectTransferAvoidsLoopbackRelayDuplication(t *testing.T) {
	csvPath := filepath.Join(t.TempDir(), "local_bench.csv")
	t.Setenv("CROC_BENCH_CSV", csvPath)

	tempFile, cleanup := createTestFile(t, 256*1024)
	defer cleanup()
	receiveDir := t.TempDir()
	t.Chdir(receiveDir)

	localPorts := freeConsecutiveTestPorts(t, 3)
	localAddress := net.JoinHostPort("127.0.0.1", localPorts[0])
	secret := "local-onehop-secret-9182"

	sender, err := newTestClient(Options{
		IsSender:      true,
		SharedSecret:  secret,
		RelayAddress:  localAddress,
		RelayPorts:    append([]string(nil), localPorts...),
		RelayPassword: "pass123",
		NoPrompt:      true,
		DisableLocal:  false,
		OnlyLocal:     true,
		Curve:         "p256",
		Overwrite:     true,
		NoCompress:    true,
		QUICStreams:   2,
	})
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := newTestClient(Options{
		IsSender:      false,
		SharedSecret:  secret,
		RelayAddress:  localAddress,
		IP:            localAddress,
		RelayPassword: "pass123",
		NoPrompt:      true,
		DisableLocal:  false,
		OnlyLocal:     true,
		Curve:         "p256",
		Overwrite:     true,
		NoCompress:    true,
		QUICStreams:   2,
	})
	if err != nil {
		t.Fatal(err)
	}

	filesInfo, emptyFolders, totalNumberFolders, err := GetFilesInfo([]string{tempFile}, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}

	results := make(chan error, 2)
	go func() {
		results <- sender.Send(filesInfo, emptyFolders, totalNumberFolders)
	}()
	waitForRelayPorts(t, localPorts)
	go func() {
		results <- receiver.Receive()
	}()
	waitForTransferResults(t, results, 2, 15*time.Second, sender, receiver)

	got, err := os.ReadFile(filepath.Join(receiveDir, filepath.Base(tempFile)))
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(tempFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("received file size = %d, want %d", len(got), len(want))
	}

	// Verify benchmetrics recorded mode=local and did not triple-count stream_bytes.
	f, err := os.Open(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil || len(rows) < 2 {
		t.Fatalf("unexpected CSV rows: %v, err=%v", rows, err)
	}
	for _, row := range rows[1:] {
		if row[2] != "local" {
			t.Fatalf("expected mode=local for --local transfer, got %q (row=%v)", row[2], row)
		}
	}
	streamTotal := benchmetrics.Global.StreamTxBytes.Load() + benchmetrics.Global.StreamRxBytes.Load()
	// With both sender and receiver running in the same test process, each chunk
	// is written once by sender and read once by receiver (2x raw bytes in-process,
	// i.e. 1x per endpoint rather than 4x with an embedded relay).
	if streamTotal > uint64(256*1024*3) {
		t.Fatalf("stream bytes indicates embedded relay duplication: %d", streamTotal)
	}
}
