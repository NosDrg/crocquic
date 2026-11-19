package croc

import (
	"errors"
	"time"

	"github.com/schollz/croc/v11/src/message"
)

// configureQUICChannel authenticates route policy and parallelism after PAKE.
// Public feature bits alone never select an unauthenticated data route.
func (c *Client) configureQUICChannel() error {
	if !c.Options.UseQUIC {
		return nil
	}
	if c.Options.IsSender {
		n := c.Options.QUICStreams
		if n < 1 || n > 8 {
			return errors.New("invalid QUIC stream count")
		}
		if c.Options.NoMultiplexing {
			n = 1
		}
		c.Options.QUICStreams = n
		return message.Send(c.connection(0), c.Key, message.Message{Type: message.TypeQUICConfig, Num: n, Message: string(c.Options.Transport)})
	}
	payload, e := c.connection(0).ReceiveWithDeadlineLimit(time.Now().Add(5*time.Second), 64*1024)
	if e != nil {
		return e
	}
	m, e := message.Decode(c.Key, payload)
	if e != nil {
		return e
	}
	if m.Type != message.TypeQUICConfig || m.Num < 1 || m.Num > 8 {
		return errors.New("invalid authenticated QUIC configuration")
	}
	switch TransportMode(m.Message) {
	case TransportAuto:
		c.direct.peerCapable = true
		c.direct.peerRequired = false
	case TransportDirect:
		c.direct.peerCapable = true
		c.direct.peerRequired = true
	case TransportRelay:
		c.direct.peerCapable = false
		c.direct.peerRequired = false
	default:
		return errors.New("invalid authenticated QUIC route policy")
	}
	c.Options.QUICStreams = m.Num
	return nil
}
