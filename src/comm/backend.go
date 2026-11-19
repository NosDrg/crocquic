package comm

import (
	"context"
	"net"
	"sync"
)

var backend struct {
	sync.RWMutex
	dial func(context.Context, string) (net.Conn, error)
}

// SetDialer installs a process-scoped CLI transport. A nil dialer fails closed.
func SetDialer(dial func(context.Context, string) (net.Conn, error)) {
	backend.Lock()
	backend.dial = dial
	backend.Unlock()
}
func customDialer() func(context.Context, string) (net.Conn, error) {
	backend.RLock()
	defer backend.RUnlock()
	return backend.dial
}
