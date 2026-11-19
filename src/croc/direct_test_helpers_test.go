package croc

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"

	"github.com/schollz/croc/v11/src/comm"
	"github.com/schollz/croc/v11/src/directtransport"
)

type fakeDirectTransport struct {
	available bool
	listen    func(context.Context, []byte, directtransport.PathEvent) (directDataListener, error)
	dial      func(context.Context, string, []byte, directtransport.PathEvent) (*directDataBundle, error)
	validate  func(string, []byte) error
}

type preparingDirectTransport struct {
	*fakeDirectTransport
	prepare        func(context.Context) (any, error)
	listenPrepared func(context.Context, []byte, directtransport.PathEvent, any) (directDataListener, error)
}

func (p *preparingDirectTransport) Prepare(ctx context.Context) (any, error) { return p.prepare(ctx) }
func (p *preparingDirectTransport) ListenPrepared(ctx context.Context, key []byte, events directtransport.PathEvent, value any) (directDataListener, error) {
	return p.listenPrepared(ctx, key, events, value)
}

type fakeDirectListener struct {
	offer     string
	accept    func(context.Context) (*directDataBundle, error)
	closed    atomic.Bool
	closeOnce sync.Once
}

func (l *fakeDirectListener) Offer() string { return l.offer }

func (l *fakeDirectListener) Accept(ctx context.Context) (*directDataBundle, error) {
	if l.accept == nil {
		return nil, errors.New("fake Direct accept is not configured")
	}
	return l.accept(ctx)
}

func (l *fakeDirectListener) Close() error {
	l.closeOnce.Do(func() { l.closed.Store(true) })
	return nil
}

func newDirectTestAttempt(control *comm.Comm) *transferAttemptState {
	return &transferAttemptState{
		errc:    make(chan error, 1),
		control: control,
		direct:  directAttemptState{setupDone: make(chan struct{})},
	}
}

func newPipeDataBundles(streams int) (sender, receiver *directDataBundle) {
	senderConnections := make([]net.Conn, streams)
	receiverConnections := make([]net.Conn, streams)
	for i := range streams {
		senderConnections[i], receiverConnections[i] = net.Pipe()
	}
	newBundle := func(connections []net.Conn) *directDataBundle {
		return &directDataBundle{
			connections: connections,
			stats: func() directtransport.BundleStats {
				return directtransport.BundleStats{Path: "direct", StreamCount: streams}
			},
			cleanup: func() error {
				for _, conn := range connections {
					_ = conn.Close()
				}
				return nil
			},
		}
	}
	return newBundle(senderConnections), newBundle(receiverConnections)
}

func (f *fakeDirectTransport) Available() bool { return f.available }

func (f *fakeDirectTransport) Listen(ctx context.Context, key []byte, events directtransport.PathEvent) (directDataListener, error) {
	if f.listen == nil {
		return nil, errors.New("fake Direct listener is not configured")
	}
	return f.listen(ctx, key, events)
}

func (f *fakeDirectTransport) Dial(ctx context.Context, offer string, key []byte, events directtransport.PathEvent) (*directDataBundle, error) {
	if f.dial == nil {
		return nil, errors.New("fake Direct dialer is not configured")
	}
	return f.dial(ctx, offer, key, events)
}

func (f *fakeDirectTransport) ValidateOffer(offer string, key []byte) error {
	if f.validate == nil {
		return nil
	}
	return f.validate(offer, key)
}

type unavailableTestDataTransport struct{}

func (*unavailableTestDataTransport) Available() bool { return false }

func (*unavailableTestDataTransport) Listen(context.Context, []byte, directtransport.PathEvent) (directDataListener, error) {
	return nil, errors.New("direct transport intentionally disabled by unit-test fixture")
}

func (*unavailableTestDataTransport) Dial(context.Context, string, []byte, directtransport.PathEvent) (*directDataBundle, error) {
	return nil, errors.New("direct transport intentionally disabled by unit-test fixture")
}

func (*unavailableTestDataTransport) ValidateOffer(string, []byte) error {
	return errors.New("direct transport intentionally disabled by unit-test fixture")
}

func newTestClient(ops Options) (*Client, error) {
	return newClient(ops, &unavailableTestDataTransport{})
}
