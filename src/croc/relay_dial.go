package croc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/schollz/croc/v11/src/comm"
	log "github.com/schollz/croc/v11/src/logger"
	"github.com/schollz/croc/v11/src/models"
	"github.com/schollz/croc/v11/src/relay"
	"github.com/schollz/croc/v11/src/utils"
	"github.com/schollz/peerdiscovery"
)

const (
	relayHappyEyeballsDelay = 50 * time.Millisecond
	relayDiscoveryStagger   = 75 * time.Millisecond
)

type rawRelayDialResult struct {
	connection *comm.Comm
	address    string
	err        error
}

type relayControlResult struct {
	connection *comm.Comm
	address    string
	banner     string
	externalIP string
	capability string
}

type receiverRelayAttempt struct {
	result relayControlResult
	local  bool
	err    error
}

func raceRelayQUIC(ctx context.Context, addresses []string, timeout, stagger time.Duration) (*comm.Comm, string, error) {
	return raceRelayQUICWithDialer(ctx, addresses, timeout, stagger, func(ctx context.Context, address string, timeout time.Duration) (*comm.Comm, error) {
		return comm.NewConnectionContext(ctx, address, timeout)
	})
}

func raceRelayQUICWithDialer(ctx context.Context, addresses []string, timeout, stagger time.Duration, dial func(context.Context, string, time.Duration) (*comm.Comm, error)) (*comm.Comm, string, error) {
	unique := make([]string, 0, len(addresses))
	for _, address := range addresses {
		address = normalizeRelayAddress(address)
		if address == "" {
			continue
		}
		seen := slices.Contains(unique, address)
		if !seen {
			unique = append(unique, address)
		}
	}
	if len(unique) == 0 {
		return nil, "", errors.New("found no addresses to connect")
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan rawRelayDialResult)
	for i, address := range unique {
		delay := time.Duration(i) * stagger
		go func(address string, delay time.Duration) {
			if delay > 0 {
				timer := time.NewTimer(delay)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-ctx.Done():
					return
				}
			}
			connection, err := dial(ctx, address, timeout)
			result := rawRelayDialResult{connection: connection, address: address, err: err}
			select {
			case results <- result:
			case <-ctx.Done():
				if connection != nil {
					connection.Close()
				}
			}
		}(address, delay)
	}

	var failures []error
	for range unique {
		select {
		case result := <-results:
			if result.err == nil && result.connection != nil {
				cancel()
				return result.connection, result.address, nil
			}
			failures = append(failures, fmt.Errorf("%s: %w", result.address, result.err))
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
	}
	return nil, "", errors.Join(failures...)
}

func (c *Client) connectRelayControl(addresses ...string) (relayControlResult, error) {
	ctx := context.Background()
	if c != nil && c.stop != nil && c.stop.ctx != nil {
		ctx = c.stop.ctx
	}
	return c.connectRelayControlContext(ctx, addresses...)
}

func (c *Client) connectRelayControlContext(ctx context.Context, addresses ...string) (relayControlResult, error) {
	connection, address, err := raceRelayQUIC(ctx, addresses, 5*time.Second, relayHappyEyeballsDelay)
	if err != nil {
		return relayControlResult{}, err
	}
	stopClose := context.AfterFunc(ctx, connection.Close)
	banner, externalIP, capability, err := relay.HandshakeRelayCapability(connection, c.Options.RelayPassword, c.Options.RoomName)
	closeStopped := stopClose()
	if ctxErr := ctx.Err(); ctxErr != nil {
		connection.Close()
		return relayControlResult{}, ctxErr
	}
	if err != nil {
		connection.Close()
		return relayControlResult{}, err
	}
	if !closeStopped {
		connection.Close()
		return relayControlResult{}, context.Canceled
	}
	return relayControlResult{
		connection: connection,
		address:    address,
		banner:     banner,
		externalIP: externalIP,
		capability: capability,
	}, nil
}

func fileDiscoveryPrefix(useQUIC bool) string {
	if useQUIC {
		return "croc-quic-v1:"
	}
	return "croc"
}

func discoveredRelayAddresses(discoveries []peerdiscovery.Discovered, quicMode ...bool) []string {
	useQUIC := len(quicMode) > 0 && quicMode[0]
	prefix := []byte(fileDiscoveryPrefix(useQUIC))
	type scoredAddr struct {
		hostPort    string
		rank        int
		isPrivateV4 bool
		isV4        bool
	}
	var scored []scoredAddr
	seen := make(map[string]struct{}, len(discoveries))
	for _, discovery := range discoveries {
		if !bytes.HasPrefix(discovery.Payload, prefix) {
			continue
		}
		rank := utils.RankOtherRoutable
		isPrivateV4 := false
		isV4 := false
		if addr, err := netip.ParseAddr(strings.Trim(discovery.Address, "[]")); err == nil {
			if utils.IsDisallowedTunnelIP(addr) || utils.IsDisallowedTunnelInterfaceName(addr.Zone()) {
				log.Debugf("ignoring disallowed tunnel discovery peer %s", discovery.Address)
				continue
			}
			rank = utils.RankLocalAddress(addr.Zone(), addr)
			isPrivateV4 = utils.IsRFC1918IPv4(addr)
			isV4 = addr.Unmap().Is4()
		}
		port := string(bytes.TrimPrefix(discovery.Payload, prefix))
		if port == "" {
			port = models.DEFAULT_PORT
		}
		hp := net.JoinHostPort(discovery.Address, port)
		if _, dup := seen[hp]; dup {
			continue
		}
		seen[hp] = struct{}{}

		scored = append(scored, scoredAddr{
			hostPort:    hp,
			rank:        rank,
			isPrivateV4: isPrivateV4,
			isV4:        isV4,
		})
	}
	slices.SortStableFunc(scored, func(a, b scoredAddr) int {
		if a.rank != b.rank {
			if a.rank < b.rank {
				return -1
			}
			return 1
		}
		if a.isPrivateV4 != b.isPrivateV4 {
			if a.isPrivateV4 {
				return -1
			}
			return 1
		}
		if a.isV4 != b.isV4 {
			if a.isV4 {
				return -1
			}
			return 1
		}
		return strings.Compare(a.hostPort, b.hostPort)
	})
	addresses := make([]string, len(scored))
	for i, s := range scored {
		addresses[i] = s.hostPort
	}
	return addresses
}

// filterDiscoveredAddressesByInterface restricts discovered host:port addresses
// to those reachable on the pinned interface (matching its IPv4/IPv6 subnets
// or IPv6 link-local zone).
func filterDiscoveredAddressesByInterface(addresses []string, ifaceFilter string) []string {
	if strings.TrimSpace(ifaceFilter) == "" || len(addresses) == 0 {
		return addresses
	}
	iface, err := utils.ValidateInterfaceName(ifaceFilter)
	if err != nil {
		return nil
	}
	ifaceAddrs, err := iface.Addrs()
	if err != nil {
		return nil
	}
	var nets []*net.IPNet
	for _, a := range ifaceAddrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			nets = append(nets, ipnet)
		}
	}
	var filtered []string
	for _, hp := range addresses {
		host, _, splitErr := net.SplitHostPort(hp)
		if splitErr != nil {
			continue
		}
		addr, parseErr := netip.ParseAddr(host)
		if parseErr != nil {
			continue
		}
		if addr.Zone() != "" {
			if strings.EqualFold(addr.Zone(), iface.Name) {
				filtered = append(filtered, hp)
			}
			continue
		}
		ip := net.IP(addr.Unmap().AsSlice())
		for _, ipnet := range nets {
			if ipnet.Contains(ip) {
				filtered = append(filtered, hp)
				break
			}
		}
	}
	return filtered
}

// connectReceiverRelayControl overlaps LAN discovery with the public relay
// dial. Only the winning raw address joins a room within each route attempt,
// and every losing authenticated connection is closed.
func (c *Client) connectReceiverRelayControl(publicAddresses ...string) (relayControlResult, bool, error) {
	routeCtx, cancel := context.WithCancel(c.stop.ctx)
	defer cancel()
	attempts := make(chan receiverRelayAttempt)
	discoveryResults := make(chan []peerdiscovery.Discovered, 1)

	go func() {
		discoveries := c.discoverReceivePeers()
		select {
		case discoveryResults <- discoveries:
		case <-routeCtx.Done():
		}
	}()

	publicPending := false
	for _, address := range publicAddresses {
		if normalizeRelayAddress(address) != "" {
			publicPending = true
			break
		}
	}
	if publicPending {
		go func() {
			timer := time.NewTimer(relayDiscoveryStagger)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-routeCtx.Done():
				return
			}
			result, err := c.connectRelayControlContext(routeCtx, publicAddresses...)
			attempt := receiverRelayAttempt{result: result, err: err}
			select {
			case attempts <- attempt:
			case <-routeCtx.Done():
				if result.connection != nil {
					result.connection.Close()
				}
			}
		}()
	}

	discoveryPending := true
	localPending := false
	var failures []error
	for discoveryPending || publicPending || localPending {
		select {
		case results := <-discoveryResults:
			discoveryPending = false
			addresses := discoveredRelayAddresses(results, c.Options.UseQUIC)
			if c.Options.Interface != "" {
				addresses = filterDiscoveredAddressesByInterface(addresses, c.Options.Interface)
			}
			if len(addresses) == 0 {
				continue
			}
			localPending = true
			go func() {
				result, err := c.connectRelayControlContext(routeCtx, addresses...)
				attempt := receiverRelayAttempt{result: result, local: true, err: err}
				select {
				case attempts <- attempt:
				case <-routeCtx.Done():
					if result.connection != nil {
						result.connection.Close()
					}
				}
			}()
		case attempt := <-attempts:
			if attempt.local {
				localPending = false
			} else {
				publicPending = false
			}
			if attempt.err != nil {
				failures = append(failures, attempt.err)
				continue
			}
			if !attempt.local && localPending {
				select {
				case localAttempt := <-attempts:
					if localAttempt.local {
						localPending = false
						if localAttempt.err == nil {
							attempt.result.connection.Close()
							return localAttempt.result, true, nil
						}
						failures = append(failures, localAttempt.err)
					} else if localAttempt.result.connection != nil {
						localAttempt.result.connection.Close()
					}
				default:
				}
			}
			return attempt.result, attempt.local, nil
		case <-routeCtx.Done():
			return relayControlResult{}, false, routeCtx.Err()
		}
	}
	if len(failures) == 0 {
		failures = append(failures, errors.New("found no relay addresses"))
	}
	return relayControlResult{}, false, errors.Join(failures...)
}
