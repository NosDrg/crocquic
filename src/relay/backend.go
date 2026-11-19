package relay

import (
	"context"
	"errors"
	"net"
	"sync"
)

var listeners struct {
	sync.RWMutex
	factory func(context.Context, string, string) (net.Listener, error)
}

func SetListenerFactory(f func(context.Context, string, string) (net.Listener, error)) {
	listeners.Lock()
	listeners.factory = f
	listeners.Unlock()
}
func CustomListener() bool {
	listeners.RLock()
	defer listeners.RUnlock()
	return listeners.factory != nil
}
func ListenContext(ctx context.Context, network, address string) (net.Listener, error) {
	listeners.RLock()
	f := listeners.factory
	listeners.RUnlock()
	if f != nil {
		return f(ctx, network, address)
	}
	return nil, errors.New("QUIC listener is not initialized; no alternate transport is available")
}

// Capability scope follows the TLS connection, while admission rate limits
// continue to use the source IP. This survives QUIC NAT rebinding.
func capabilitySource(c net.Conn) string {
	if scoped, ok := c.(interface{ RelayCapabilityScope() string }); ok {
		return scoped.RelayCapabilityScope()
	}
	return canonicalSource(c.RemoteAddr())
}
