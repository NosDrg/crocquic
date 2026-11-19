// Package directtransport defines file-engine callbacks; the implementation is
// exclusively ICE/UDP plus mutually authenticated QUIC in src/directquic.
package directtransport

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

type PathEvent func(string)
type BundleStats struct {
	Path                     string
	StreamCount              int
	SetupDuration            time.Duration
	BytesSent, BytesReceived int64
}

func Available() bool { return true }
func IsExpectedClose(err error) bool {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "closed network connection") || strings.Contains(s, "connection was closed") || strings.Contains(s, "application error 0x0")
}
