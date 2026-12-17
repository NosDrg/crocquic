package relay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/schollz/croc/v11/src/comm"
	"github.com/schollz/croc/v11/src/crypt"
	"github.com/schollz/croc/v11/src/redact"
	"github.com/schollz/pake/v3"
)

// DefaultObservedAddrTimeout bounds reflexive-address discovery against a
// relay so startup never stalls on unreachable or slow paths.
const DefaultObservedAddrTimeout = 1500 * time.Millisecond

// ParseObservedUDPAddr validates and parses an IP:Port string reported by a
// relay server (or peer) into a *net.UDPAddr.
func ParseObservedUDPAddr(raw string) (*net.UDPAddr, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty observed address")
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid observed address %q: %w", raw, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid observed port in %q", raw)
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return nil, fmt.Errorf("invalid observed IP in %q: %w", raw, err)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() {
		return nil, fmt.Errorf("non-routable observed IP in %q", raw)
	}
	return &net.UDPAddr{
		IP:   net.IP(addr.AsSlice()),
		Port: port,
		Zone: addr.Zone(),
	}, nil
}

// QueryObservedAddr queries the configured crocquic relay for the client's
// reflexive (NAT-mapped) external IP:Port using the existing authenticated
// relay handshake with the reserved ping room. It never creates a transfer
// room on the relay and is strictly bounded by DefaultObservedAddrTimeout.
func QueryObservedAddr(ctx context.Context, address, password string) (*net.UDPAddr, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	queryCtx, cancel := context.WithTimeout(ctx, DefaultObservedAddrTimeout)
	defer cancel()

	var err error
	defer func() { err = redact.Error(err, password) }()

	c, err := comm.NewConnectionContext(queryCtx, address, DefaultObservedAddrTimeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stopClose := context.AfterFunc(queryCtx, c.Close)
	defer stopClose()

	observedRaw, err := handshakeObservedAddr(c, password, queryCtx)
	if err != nil {
		return nil, err
	}
	return ParseObservedUDPAddr(observedRaw)
}

func handshakeObservedAddr(c *comm.Comm, password string, ctx context.Context) (string, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(DefaultObservedAddrTimeout)
	}
	A, err := pake.InitCurve(weakKey, 0, "siec")
	if err != nil {
		return "", err
	}
	if err = c.Send(A.Bytes()); err != nil {
		return "", err
	}
	data, err := c.ReceiveWithDeadline(deadline)
	if err != nil {
		return "", err
	}
	if err = A.Update(data); err != nil {
		return "", err
	}
	strongKey, err := A.SessionKey()
	if err != nil {
		return "", err
	}
	strongKeyForEncryption, salt, err := crypt.New(strongKey, nil)
	if err != nil {
		return "", err
	}
	if err = c.Send(salt); err != nil {
		return "", err
	}
	bSend, err := crypt.Encrypt([]byte(password), strongKeyForEncryption)
	if err != nil {
		return "", err
	}
	if err = c.Send(bSend); err != nil {
		return "", err
	}
	bRoom, err := crypt.Encrypt([]byte(pingRoom), strongKeyForEncryption)
	if err != nil {
		return "", err
	}
	if err = c.Send(bRoom); err != nil {
		return "", err
	}
	enc, err := c.ReceiveWithDeadline(deadline)
	if err != nil {
		return "", err
	}
	plain, err := crypt.Decrypt(enc, strongKeyForEncryption)
	if err != nil {
		return "", err
	}
	parts := strings.Split(string(plain), "|||")
	if len(parts) < 2 {
		return "", errors.New("relay response missing observed address")
	}
	return parts[1], nil
}
