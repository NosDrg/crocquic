package croc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/schollz/croc/v11/src/comm"
	"github.com/schollz/croc/v11/src/crypt"
	log "github.com/schollz/croc/v11/src/logger"
	"github.com/schollz/croc/v11/src/relay"
	"github.com/schollz/pake/v3"
)

const (
	localHandshakeFirstMessageLimit = 64 * 1024
	localHandshakeSaltLimit         = 64
	localHandshakePasswordLimit     = 4 * 1024
	localHandshakeRoomLimit         = 1024
)

var localRelayWeakKey = []byte{1, 2, 3}

type localPeerAdmission struct {
	conn *comm.Comm
	room string
}

// Keep each bound wildcard socket open through handoff to the local QUIC server,
// closing the group if reservation fails.
func reserveLocalRelayListeners(ctx context.Context, firstPort, count int,
	listen func(context.Context, string, string) (net.Listener, error),
) ([]net.Listener, error) {
	if firstPort < 1 || firstPort > 65535 || count < 1 {
		return nil, errors.New("local relay needs a valid first port and positive listener count")
	}
	listeners := make([]net.Listener, 0, count)
	success := false
	defer func() {
		if !success {
			for _, listener := range listeners {
				listener.Close()
			}
		}
	}()
	var lastErr error
	for port := firstPort; port < min(firstPort+200, 65536); port++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		listener, err := listen(ctx, "quic", net.JoinHostPort("", strconv.Itoa(port)))
		if err != nil {
			lastErr = err
			continue
		}
		listeners = append(listeners, listener)
		if len(listeners) == count {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			success = true
			return listeners, nil
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	err := fmt.Errorf("not enough open ports to run local relay: reserved %d of %d", len(listeners), count)
	if lastErr != nil {
		err = fmt.Errorf("%w: %w", err, lastErr)
	}
	return nil, err
}

func (c *Client) setupLocalRelay() error {
	if len(c.Options.RelayPorts) == 0 {
		return errors.New("local relay needs at least one port")
	}
	firstPort, err := strconv.Atoi(c.Options.RelayPorts[0])
	if err != nil {
		return fmt.Errorf("invalid local relay port: %w", err)
	}
	listen := func(ctx context.Context, network, address string) (net.Listener, error) {
		return relay.ListenContext(ctx, "quic", address)
	}
	listeners, err := reserveLocalRelayListeners(c.stop.ctx, firstPort, len(c.Options.RelayPorts), listen)
	if err != nil {
		return err
	}
	relayCtx, cancelRelay := context.WithCancel(c.stop.ctx)
	closeListeners := sync.OnceFunc(func() {
		cancelRelay()
		for _, listener := range listeners {
			listener.Close()
		}
	})
	stopClose := context.AfterFunc(relayCtx, closeListeners)

	localRelayPorts := make([]string, len(listeners))
	for i, listener := range listeners {
		_, port, err := net.SplitHostPort(listener.Addr().String())
		if err != nil {
			closeListeners()
			stopClose()
			return fmt.Errorf("invalid local relay address: %w", err)
		}
		localRelayPorts[i] = port
	}
	// Capture these before external relay negotiation can overwrite RelayPorts.
	c.Options.RelayPorts = localRelayPorts
	c.localRelayPort = localRelayPorts[0]
	localRelayBanner := strings.Join(localRelayPorts[1:], ",")
	c.localControlBanner = localRelayBanner
	c.localControlIn = make(chan localPeerAdmission, 8)
	c.localDataIn = make([]chan localPeerAdmission, len(listeners)-1)
	for i := range c.localDataIn {
		c.localDataIn[i] = make(chan localPeerAdmission, 8)
	}
	if len(listeners) > 1 {
		if capSet, capErr := relay.NewRelayCapabilitySet(len(listeners) - 1); capErr == nil {
			for range listeners {
				capSet.RegisterPort()
			}
			c.localCapabilities = capSet
		}
	}

	debugLevel := "warn"
	if c.Options.Debug {
		debugLevel = "debug"
	}
	password := c.Options.RelayPassword
	var workers sync.WaitGroup
	for i, listener := range listeners {
		idx := i
		ln := listener
		workers.Go(func() {
			defer closeListeners()
			if c.stop.customRun {
				if err := c.stop.run(relayCtx, debugLevel, ln, password, localRelayBanner); err != nil {
					log.Errorf("local relay stopped: %v", err)
				}
				return
			}
			banner := ""
			if idx == 0 {
				banner = localRelayBanner
			}
			if err := c.serveDirectLocalListener(relayCtx, idx, ln, password, banner); err != nil {
				log.Errorf("local direct listener stopped: %v", err)
			}
		})
	}
	go func() {
		workers.Wait()
		stopClose()
		closeListeners()
	}()
	return nil
}

// serveDirectLocalListener accepts incoming receiver QUIC streams directly on
// the sender's listener without spawning an intermediate relay forwarding loop.
func (c *Client) serveDirectLocalListener(ctx context.Context, portIdx int, listener net.Listener, password, banner string) error {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go c.handleDirectLocalConn(ctx, portIdx, conn, password, banner)
	}
}

func (c *Client) handleDirectLocalConn(ctx context.Context, portIdx int, rawConn net.Conn, password, banner string) {
	stopClose := context.AfterFunc(ctx, func() { _ = rawConn.Close() })
	defer stopClose()

	cm := comm.New(rawConn)
	deadline := time.Now().Add(30 * time.Second)
	send := func(msg []byte) error {
		if err := cm.Connection().SetWriteDeadline(deadline); err != nil {
			return err
		}
		return cm.Send(msg)
	}

	firstMsg, err := cm.ReceiveWithDeadlineLimit(deadline, localHandshakeFirstMessageLimit)
	if err != nil {
		cm.Close()
		return
	}
	if bytes.Equal(firstMsg, []byte("ping")) {
		_ = send([]byte("pong"))
		cm.Close()
		return
	}
	if room, ok := relay.VerifyFastAdmission(c.localCapabilities, cm.Connection(), firstMsg); ok {
		if portIdx == 0 {
			cm.Close()
			return
		}
		if err := send([]byte("ok")); err != nil {
			cm.Close()
			return
		}
		_ = rawConn.SetDeadline(time.Time{})
		c.enqueueDirectLocalPeer(ctx, portIdx, localPeerAdmission{conn: cm, room: room})
		return
	}

	B, err := pake.InitCurve(localRelayWeakKey, 1, "siec")
	if err != nil {
		cm.Close()
		return
	}
	if err = B.Update(firstMsg); err != nil {
		cm.Close()
		return
	}
	if err = send(B.Bytes()); err != nil {
		cm.Close()
		return
	}
	strongKey, err := B.SessionKey()
	if err != nil {
		cm.Close()
		return
	}
	salt, err := cm.ReceiveWithDeadlineLimit(deadline, localHandshakeSaltLimit)
	if err != nil {
		cm.Close()
		return
	}
	strongKeyForEncryption, _, err := crypt.New(strongKey, salt)
	if err != nil {
		cm.Close()
		return
	}
	passwordCipher, err := crypt.NewAESGCM(strongKeyForEncryption)
	if err != nil {
		cm.Close()
		return
	}
	passwordLimit := max(localHandshakePasswordLimit, len(password)+passwordCipher.NonceSize()+passwordCipher.Overhead())
	passwordBytesEnc, err := cm.ReceiveWithDeadlineLimit(deadline, passwordLimit)
	if err != nil {
		cm.Close()
		return
	}
	passwordBytes, err := crypt.DecryptAEAD(passwordBytesEnc, passwordCipher)
	if err != nil {
		cm.Close()
		return
	}
	if strings.TrimSpace(string(passwordBytes)) != strings.TrimSpace(password) {
		if enc, encErr := crypt.Encrypt([]byte("bad password"), strongKeyForEncryption); encErr == nil {
			_ = send(enc)
		}
		cm.Close()
		return
	}

	var room string
	if c.localCapabilities != nil && banner != "" {
		earlyDeadline := minTime(time.Now().Add(5*time.Millisecond), deadline)
		earlyRoom, earlyErr := cm.ReceiveWithDeadlineLimit(earlyDeadline, localHandshakeRoomLimit)
		if earlyErr == nil && len(earlyRoom) > 0 {
			roomBytes, decErr := crypt.Decrypt(earlyRoom, strongKeyForEncryption)
			if decErr != nil {
				cm.Close()
				return
			}
			room = string(roomBytes)
		} else if earlyErr != nil {
			if netErr, ok := earlyErr.(net.Error); !ok || !netErr.Timeout() {
				cm.Close()
				return
			}
		}
	}

	respBanner := banner
	if len(respBanner) == 0 {
		respBanner = "ok"
	}
	response := respBanner + "|||" + rawConn.RemoteAddr().String()
	if room != "" && c.localCapabilities != nil && banner != "" {
		if capability, issueErr := c.localCapabilities.IssueForConn(rawConn, room); issueErr == nil {
			response += "|||" + capability
		}
	}
	bSend, err := crypt.Encrypt([]byte(response), strongKeyForEncryption)
	if err != nil || send(bSend) != nil {
		cm.Close()
		return
	}
	if room == "" {
		encRoom, recErr := cm.ReceiveWithDeadlineLimit(deadline, localHandshakeRoomLimit)
		if recErr != nil {
			cm.Close()
			return
		}
		roomBytes, decErr := crypt.Decrypt(encRoom, strongKeyForEncryption)
		if decErr != nil {
			cm.Close()
			return
		}
		room = string(roomBytes)
	}
	okEnc, err := crypt.Encrypt([]byte("ok"), strongKeyForEncryption)
	if err != nil || send(okEnc) != nil {
		cm.Close()
		return
	}
	_ = rawConn.SetDeadline(time.Time{})
	c.enqueueDirectLocalPeer(ctx, portIdx, localPeerAdmission{conn: cm, room: room})
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (c *Client) enqueueDirectLocalPeer(ctx context.Context, portIdx int, peer localPeerAdmission) {
	var ch chan localPeerAdmission
	if portIdx == 0 {
		ch = c.localControlIn
	} else if portIdx-1 < len(c.localDataIn) {
		ch = c.localDataIn[portIdx-1]
	}
	if ch == nil {
		peer.conn.Close()
		return
	}
	select {
	case ch <- peer:
	case <-ctx.Done():
		peer.conn.Close()
	}
}

func (c *Client) acceptDirectLocalControl(ctx context.Context, expectedRoom string) (*comm.Comm, error) {
	for {
		select {
		case peer := <-c.localControlIn:
			if expectedRoom != "" && peer.room != expectedRoom {
				peer.conn.Close()
				continue
			}
			for {
				if err := ctx.Err(); err != nil {
					peer.conn.Close()
					return nil, err
				}
				data, err := peer.conn.Receive()
				if err != nil {
					peer.conn.Close()
					break
				}
				if bytes.Equal(data, handshakeRequest) {
					return peer.conn, nil
				} else if bytes.Equal(data, []byte{1}) {
					continue
				}
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (c *Client) acceptDirectLocalDataChannels(attempt *transferAttemptState, indices []int) error {
	var wg sync.WaitGroup
	errc := make(chan error, len(indices))
	wg.Add(len(indices))
	for _, index := range indices {
		if index < 0 || index >= len(c.localDataIn) || index >= 8 {
			wg.Done()
			errc <- fmt.Errorf("invalid local data index %d", index)
			continue
		}
		go func(j int) {
			defer wg.Done()
			expectedRoom := fmt.Sprintf("%s-%d", c.Options.RoomName, j)
			ch := c.localDataIn[j]
			timer := time.NewTimer(30 * time.Second)
			defer timer.Stop()
			for {
				select {
				case peer := <-ch:
					if peer.room != expectedRoom {
						peer.conn.Close()
						continue
					}
					attempt.dataMu.Lock()
					if attempt.dataClosed {
						attempt.dataMu.Unlock()
						peer.conn.Close()
						return
					}
					installed := c.installRelayDataConnection(j+1, peer.conn)
					attempt.dataMu.Unlock()
					if !installed {
						return
					}
					c.startLateSenderWorker(peer.conn, attempt)
					return
				case <-timer.C:
					errc <- fmt.Errorf("timed out waiting for local data stream %d", j)
					return
				case <-c.stop.ctx.Done():
					errc <- c.stop.ctx.Err()
					return
				case <-attempt.contextDone():
					errc <- context.Cause(attempt.ctx)
					return
				}
			}
		}(index)
	}
	wg.Wait()
	close(errc)
	for err := range errc {
		if err != nil {
			return err
		}
	}
	return nil
}
