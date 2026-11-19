package croc

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/schollz/croc/v11/src/directtransport"
	log "github.com/schollz/croc/v11/src/logger"
)

// directDataTransport keeps Direct construction behind a client-owned seam.
// The older "derp" CLI value remains an alias for direct QUIC.
type directDataTransport interface {
	Available() bool
	Listen(context.Context, []byte, directtransport.PathEvent) (directDataListener, error)
	Dial(context.Context, string, []byte, directtransport.PathEvent) (*directDataBundle, error)
	ValidateOffer(string, []byte) error
}

type directPreparingTransport interface {
	Prepare(context.Context) (any, error)
	ListenPrepared(context.Context, []byte, directtransport.PathEvent, any) (directDataListener, error)
}

func (c *Client) dataTransport() directDataTransport {
	if c.direct.transport == nil {
		c.direct.transport = newQUICDataTransport(c, c.Options)
	}
	return c.direct.transport
}

type directDataBundle struct {
	connections []net.Conn
	stats       func() directtransport.BundleStats
	cleanup     func() error
	closeOnce   sync.Once
	closeErr    error
}

func (b *directDataBundle) addCleanup(cleanup func()) {
	if b == nil || cleanup == nil {
		return
	}
	previous := b.cleanup
	b.cleanup = func() error {
		var err error
		if previous != nil {
			err = previous()
		}
		cleanup()
		return err
	}
}

func (b *directDataBundle) Close() error {
	if b == nil {
		return nil
	}
	b.closeOnce.Do(func() {
		stats := directtransport.BundleStats{}
		if b.stats != nil {
			stats = b.stats()
		}
		if b.cleanup != nil {
			b.closeErr = b.cleanup()
		}
		log.Debugf("Direct transport summary: path=%s streams=%d setup=%s sent=%d received=%d",
			stats.Path, stats.StreamCount, stats.SetupDuration, stats.BytesSent, stats.BytesReceived)
	})
	return b.closeErr
}

type directDataListener interface {
	Offer() string
	Accept(context.Context) (*directDataBundle, error)
	Close() error
}

func validateDirectBundle(bundle *directDataBundle) error {
	if bundle == nil || len(bundle.connections) == 0 {
		return errors.New("Direct returned an empty connection bundle")
	}
	for _, raw := range bundle.connections {
		if raw == nil {
			return errors.New("Direct returned an empty connection")
		}
	}
	return nil
}
