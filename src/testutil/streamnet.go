// Package testutil provides real QUIC/UDP listeners for protocol unit tests.
// Each fixture owns its UDP listener; the production relay instead multiplexes
// all its logical channels on one listener. No fixture opens stream sockets.
package testutil

import (
	"context"
	"github.com/schollz/croc/v11/src/quictransport"
	"net"
	"sync"
)

type listener struct {
	net.Listener
	manager *quictransport.Manager
	address net.Addr
}

func Listen(network, address string) (net.Listener, error) {
	m, err := quictransport.New(context.Background(), quictransport.Config{})
	if err != nil {
		return nil, err
	}
	if err = m.Bind(address); err != nil {
		m.Close()
		return nil, err
	}
	actual := m.LocalAddr()
	l, err := m.Listen(context.Background(), "quic", actual.String())
	if err != nil {
		m.Close()
		return nil, err
	}
	return &listener{l, m, actual}, nil
}
func ListenContext(ctx context.Context, network, address string) (net.Listener, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return Listen(network, address)
}
func (l *listener) Addr() net.Addr { return l.address }
func (l *listener) Close() error   { return l.manager.Close() }
func (l *listener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	return fixtureConn{c}, nil
}

// Legacy admission unit tests exercise address scoping. The production adapter
// always uses a TLS exporter scope, verified separately in transport tests.
type fixtureConn struct{ net.Conn }

func (c fixtureConn) RelayCapabilityScope() string {
	h, _, e := net.SplitHostPort(c.RemoteAddr().String())
	if e != nil {
		return c.RemoteAddr().String()
	}
	return h
}

var client struct {
	sync.Mutex
	m *quictransport.Manager
}

func DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	client.Lock()
	if client.m == nil {
		m, err := quictransport.New(context.Background(), quictransport.Config{})
		if err != nil {
			client.Unlock()
			return nil, err
		}
		client.m = m
	}
	m := client.m
	client.Unlock()
	return m.Dial(ctx, address)
}
