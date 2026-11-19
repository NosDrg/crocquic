package croc

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/schollz/croc/v11/src/comm"
	"github.com/schollz/croc/v11/src/directtransport"
	"github.com/schollz/croc/v11/src/message"
)

func stagedTestBundle(path string) *directDataBundle {
	local, remote := net.Pipe()
	return &directDataBundle{
		connections: []net.Conn{local},
		stats: func() directtransport.BundleStats {
			return directtransport.BundleStats{Path: path, StreamCount: 1}
		},
		cleanup: func() error {
			_ = local.Close()
			return remote.Close()
		},
	}
}

func stagedTestClient(t *testing.T, accept func(context.Context) (*directDataBundle, error)) (*Client, *fakeDirectListener, *comm.Comm, *transferAttemptState) {
	t.Helper()
	listener := &fakeDirectListener{offer: "staged-offer", accept: accept}
	provider := &fakeDirectTransport{
		available: true,
		listen: func(context.Context, []byte, directtransport.PathEvent) (directDataListener, error) {
			return listener, nil
		},
	}
	client, peer, attempt := stagedTestClientWithTransport(t, provider)
	return client, listener, peer, attempt
}

func stagedTestClientWithTransport(t *testing.T, provider directDataTransport) (*Client, *comm.Comm, *transferAttemptState) {
	t.Helper()
	local, remote := net.Pipe()
	control := comm.New(local)
	client := &Client{
		Options:                  Options{IsSender: true, Transport: TransportAuto, RelayPorts: []string{"1", "2", "3", "4"}},
		Key:                      []byte("0123456789abcdef0123456789abcdef"),
		peerInlineMetadata:       true,
		peerStagedTransport:      true,
		peerImplicitDirectReady:  true,
		stop:                     newStop(context.Background()),
		conn:                     []*comm.Comm{control},
		direct:                   directClientState{transport: provider, peerCapable: true},
		stagedRelayDelayOverride: 5 * time.Millisecond,
		stagedSelectionOverride:  40 * time.Millisecond,
	}
	attempt := newDirectTestAttempt(control)
	return client, comm.New(remote), attempt
}

func readStagedMessages(t *testing.T, control *comm.Comm, key []byte, count int) <-chan []message.Message {
	t.Helper()
	result := make(chan []message.Message, 1)
	go func() {
		messages := make([]message.Message, 0, count)
		for range count {
			payload, err := control.Receive()
			if err != nil {
				result <- messages
				return
			}
			decoded, err := message.Decode(key, payload)
			if err != nil {
				result <- messages
				return
			}
			messages = append(messages, decoded)
		}
		result <- messages
	}()
	return result
}

func TestStagedTransportDirectDirectWins(t *testing.T) {
	client, _, peer, attempt := stagedTestClient(t, func(context.Context) (*directDataBundle, error) {
		return stagedTestBundle("direct"), nil
	})
	defer peer.Close()
	messages := readStagedMessages(t, peer, client.Key, 2)
	if err := client.activateStagedTransportSender(attempt); err != nil {
		t.Fatal(err)
	}
	defer client.closeDirectBundle()
	got := <-messages
	if len(got) != 2 || got[0].Type != message.TypeDirectOffer || got[1].Type != message.TypeTransportSelect || got[1].Message != string(TransportDirect) {
		t.Fatalf("messages = %+v", got)
	}
	if client.selectedDataTransport.Load() != selectedTransportDirect {
		t.Fatal("Direct was not selected")
	}
}

func TestStagedTransportRelayStandbyWins(t *testing.T) {
	client, listener, peer, attempt := stagedTestClient(t, func(ctx context.Context) (*directDataBundle, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	defer peer.Close()
	var opens atomic.Int32
	client.relayDataOpen = func(*transferAttemptState, []int, bool) error {
		opens.Add(1)
		return nil
	}
	messages := readStagedMessages(t, peer, client.Key, 4)
	if err := client.activateStagedTransportSender(attempt); err != nil {
		t.Fatal(err)
	}
	got := <-messages
	if len(got) != 4 || got[1].Type != message.TypeRelayStandby || got[2].Message != string(TransportRelay) || got[3].Type != message.TypeRelayRamp {
		t.Fatalf("messages = %+v", got)
	}
	if !listener.closed.Load() || client.selectedDataTransport.Load() != selectedTransportRelay {
		t.Fatal("relay selection did not clean up Direct")
	}
	deadline := time.Now().Add(time.Second)
	for opens.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if opens.Load() != 2 {
		t.Fatalf("relay open phases = %d", opens.Load())
	}
}

func TestStagedTransportRelayRacesBlockedDirectPreparation(t *testing.T) {
	prepareCanceled := make(chan struct{})
	provider := &preparingDirectTransport{
		fakeDirectTransport: &fakeDirectTransport{available: true},
		prepare: func(ctx context.Context) (any, error) {
			<-ctx.Done()
			close(prepareCanceled)
			return nil, ctx.Err()
		},
	}
	client, peer, attempt := stagedTestClientWithTransport(t, provider)
	defer peer.Close()
	client.direct.transferBytes.Store(autoDirectThresholdBytes)
	client.startDirectPreparation()
	client.stagedSelectionOverride = time.Hour
	client.relayDataOpen = func(*transferAttemptState, []int, bool) error { return nil }

	messages := readStagedMessages(t, peer, client.Key, 3)
	result := make(chan error, 1)
	go func() { result <- client.activateStagedTransportSender(attempt) }()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("relay standby waited for blocked Direct preparation")
	}
	got := <-messages
	if len(got) != 3 || got[0].Type != message.TypeRelayStandby || got[1].Type != message.TypeTransportSelect || got[1].Message != string(TransportRelay) || got[2].Type != message.TypeRelayRamp {
		t.Fatalf("messages = %+v", got)
	}
	select {
	case <-prepareCanceled:
	case <-time.After(time.Second):
		t.Fatal("relay selection did not cancel Direct preparation")
	}
}

func TestStagedTransportListenerFailureStartsStandbyImmediately(t *testing.T) {
	provider := &fakeDirectTransport{
		available: true,
		listen: func(context.Context, []byte, directtransport.PathEvent) (directDataListener, error) {
			return nil, errors.New("listener failed")
		},
	}
	client, peer, attempt := stagedTestClientWithTransport(t, provider)
	defer peer.Close()
	client.stagedRelayDelayOverride = time.Hour
	client.stagedSelectionOverride = time.Hour
	client.relayDataOpen = func(*transferAttemptState, []int, bool) error { return nil }

	messages := readStagedMessages(t, peer, client.Key, 3)
	result := make(chan error, 1)
	go func() { result <- client.activateStagedTransportSender(attempt) }()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("listener failure waited for the relay timer")
	}
	got := <-messages
	if len(got) != 3 || got[0].Type != message.TypeRelayStandby || got[1].Message != string(TransportRelay) || got[2].Type != message.TypeRelayRamp {
		t.Fatalf("messages = %+v", got)
	}
}

func TestStagedTransportUsesDERPWhenRelayFails(t *testing.T) {
	client, _, peer, attempt := stagedTestClient(t, func(context.Context) (*directDataBundle, error) {
		return stagedTestBundle("derp"), nil
	})
	defer peer.Close()
	client.relayDataOpen = func(*transferAttemptState, []int, bool) error { return errors.New("relay failed") }
	messages := readStagedMessages(t, peer, client.Key, 3)
	if err := client.activateStagedTransportSender(attempt); err != nil {
		t.Fatal(err)
	}
	defer client.closeDirectBundle()
	got := <-messages
	if len(got) != 3 || got[1].Type != message.TypeRelayStandby || got[2].Message != string(TransportDirect) {
		t.Fatalf("messages = %+v", got)
	}
}

func TestStagedTransportDeadlineCleansUp(t *testing.T) {
	client, listener, peer, attempt := stagedTestClient(t, func(ctx context.Context) (*directDataBundle, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	defer peer.Close()
	client.relayDataOpen = func(*transferAttemptState, []int, bool) error { return errors.New("relay failed") }
	messages := readStagedMessages(t, peer, client.Key, 2)
	if err := client.activateStagedTransportSender(attempt); err == nil {
		t.Fatal("staged deadline unexpectedly succeeded")
	}
	<-messages
	if !listener.closed.Load() {
		t.Fatal("deadline did not close Direct listener")
	}
}

func TestStagedReceiverRelaySelectionFallsBackWithoutStandby(t *testing.T) {
	client := &Client{
		Options:             Options{Transport: TransportAuto, RelayPorts: []string{"1", "2", "3", "4"}},
		conn:                make([]*comm.Comm, 1),
		peerInlineMetadata:  true,
		peerStagedTransport: true,
		stop:                newStop(context.Background()),
		direct:              directClientState{transport: &fakeDirectTransport{available: true}, peerCapable: true},
	}
	attempt := newDirectTestAttempt(nil)
	var opened []int
	var receive bool
	client.relayDataOpen = func(_ *transferAttemptState, indices []int, startReceive bool) error {
		opened = append([]int(nil), indices...)
		receive = startReceive
		return nil
	}

	if err := client.processTransportSelect(message.Message{Type: message.TypeTransportSelect, Message: string(TransportRelay)}, attempt); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(opened, []int{0, 1, 2, 3}) || !receive {
		t.Fatalf("normal relay activation = indices %v, receive %t", opened, receive)
	}
	if client.selectedDataTransport.Load() != selectedTransportRelay || !client.lifecycleSnapshot().ChannelSecured {
		t.Fatal("normal relay fallback did not complete activation")
	}

	lateBundle := stagedTestBundle("direct")
	if err := attempt.setDirectPending(lateBundle, nil); !errors.Is(err, errDirectSetupFinished) {
		t.Fatalf("late Direct result error = %v", err)
	}
	if _, err := lateBundle.connections[0].Write([]byte("late")); err == nil {
		t.Fatal("late Direct result was not closed")
	}
}

func TestStagedReceiverRelaySelectionCommitsReadyStandby(t *testing.T) {
	client := &Client{
		Options:             Options{Transport: TransportAuto, RelayPorts: []string{"1", "2", "3", "4"}},
		conn:                make([]*comm.Comm, 1),
		peerInlineMetadata:  true,
		peerStagedTransport: true,
		stop:                newStop(context.Background()),
		direct:              directClientState{transport: &fakeDirectTransport{available: true}, peerCapable: true},
	}
	attempt := newDirectTestAttempt(nil)
	var opens atomic.Int32
	client.relayDataOpen = func(_ *transferAttemptState, indices []int, startReceive bool) error {
		if !slices.Equal(indices, []int{0, 1}) || startReceive {
			t.Fatalf("standby relay activation = indices %v, receive %t", indices, startReceive)
		}
		opens.Add(1)
		return nil
	}

	if err := client.processRelayStandby(attempt); err != nil {
		t.Fatal(err)
	}
	if err := client.processTransportSelect(message.Message{Type: message.TypeTransportSelect, Message: string(TransportRelay)}, attempt); err != nil {
		t.Fatal(err)
	}
	if opens.Load() != 1 {
		t.Fatalf("ready standby channels were reopened %d times", opens.Load())
	}
	if client.selectedDataTransport.Load() != selectedTransportRelay || !client.lifecycleSnapshot().ChannelSecured {
		t.Fatal("ready standby relay did not complete activation")
	}
}
