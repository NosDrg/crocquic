package croc

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"

	"github.com/schollz/croc/v11/src/comm"
	log "github.com/schollz/croc/v11/src/logger"
)

const (
	// p2pSingleEncryptFeature advertises support for skipping redundant
	// application-layer AES-GCM on channel-bound direct P2P QUIC data streams.
	p2pSingleEncryptFeature = "p2p-single-encrypt-v1"
	p2pChannelBindingDomain = "croc-p2p-single-encrypt-v1:"
)

// tlsChannelBinder is implemented by QUIC stream connections that can export
// TLS 1.3 channel-binding keying material (RFC 8446 / RFC 5705).
type tlsChannelBinder interface {
	TLSChannelBinding() ([]byte, error)
}

// isDirectP2PQUIC returns true only when the active data transport is a
// verified direct 1-hop QUIC path (either direct ICE/QUIC or local direct QUIC).
// Remote relay routes always return false.
func (c *Client) isDirectP2PQUIC() bool {
	switch c.selectedDataTransport.Load() {
	case selectedTransportDirect:
		return true
	case selectedTransportRelay:
		address, _ := c.currentRelayControlRoute()
		return c.relayControlRouteIsPeerToPeer(address)
	default:
		return false
	}
}

// p2pChannelBindingMAC computes a PAKE-keyed HMAC over the TLS 1.3 channel
// bindings of every active data connection. Because a relay or LAN MITM
// terminates separate TLS 1.3 sessions on each leg, their exported keying
// material will never match across sender and receiver.
func (c *Client) p2pChannelBindingMAC() (string, bool) {
	mac, ok, _ := c.p2pChannelBindingMACWithReason()
	return mac, ok
}

func (c *Client) p2pChannelBindingMACWithReason() (string, bool, string) {
	if !c.Options.P2PSingleEncrypt {
		return "", false, "disabled"
	}
	if !c.isDirectP2PQUIC() {
		return "", false, "relay-route"
	}
	if len(c.Key) < 16 {
		return "", false, "key-unavailable"
	}
	conns := c.connectionsSnapshot()
	if len(conns) <= 1 {
		return "", false, "no-data-connections"
	}
	// Client.conn is pre-allocated to 16 slots in croc.New(); collect only the
	// populated active data connections from conns[1:] rather than failing on
	// trailing unused nil slots.
	activeDataConns := make([]*comm.Comm, 0, len(conns)-1)
	for _, dc := range conns[1:] {
		if dc != nil {
			activeDataConns = append(activeDataConns, dc)
		}
	}
	if len(activeDataConns) == 0 {
		return "", false, "no-data-connections"
	}

	digest := sha256.New()
	var countBuf [4]byte
	binary.LittleEndian.PutUint32(countBuf[:], uint32(len(activeDataConns)))
	digest.Write(countBuf[:])

	for i, dc := range activeDataConns {
		if dc.Connection() == nil {
			log.Debugf("p2p-single-encrypt data stream %d has nil underlying connection", i)
			return "", false, "ekm-unavailable"
		}
		binder, ok := dc.Connection().(tlsChannelBinder)
		if !ok {
			log.Debugf("p2p-single-encrypt data stream %d (%T) does not implement TLSChannelBinding", i, dc.Connection())
			return "", false, "ekm-unavailable"
		}
		ekm, err := binder.TLSChannelBinding()
		if err != nil || len(ekm) != 32 {
			log.Debugf("p2p-single-encrypt data stream %d TLSChannelBinding failed: len=%d err=%v", i, len(ekm), err)
			return "", false, "ekm-unavailable"
		}
		digest.Write(ekm)
	}

	mac := hmac.New(sha256.New, c.Key)
	mac.Write([]byte(p2pChannelBindingDomain))
	mac.Write(digest.Sum(nil))
	return hex.EncodeToString(mac.Sum(nil)), true, ""
}

func (c *Client) resetP2PSingleEncrypt() {
	c.p2pSingleEncryptActive.Store(false)
	c.peerP2PSingleEncryptOffered = false
}

// senderP2PSingleEncryptOffer returns the feature flag and channel-binding MAC
// to include in SenderInfo when direct P2P single-encryption is eligible.
func (c *Client) senderP2PSingleEncryptOffer() (string, bool) {
	mac, ok, reason := c.p2pChannelBindingMACWithReason()
	if !ok && c.Options.P2PSingleEncrypt {
		log.Infof("p2p-single-encrypt fallback to AES-GCM: reason=%s", reason)
	}
	return mac, ok
}

// evaluateSenderP2PSingleEncryptOffer verifies the sender's channel-binding MAC
// on the receiver without activating single-encrypt until RemoteFileRequest is sent.
func (c *Client) evaluateSenderP2PSingleEncryptOffer(info SenderInfo) {
	c.p2pSingleEncryptActive.Store(false)
	c.peerP2PSingleEncryptOffered = false
	if !c.Options.P2PSingleEncrypt {
		return
	}
	localMAC, ok, reason := c.p2pChannelBindingMACWithReason()
	if !ok {
		log.Infof("p2p-single-encrypt fallback to AES-GCM: reason=%s", reason)
		return
	}
	if !supportsFeature(info.Features, p2pSingleEncryptFeature) || info.P2PChannelBinding == "" {
		log.Infof("p2p-single-encrypt fallback to AES-GCM: reason=peer-not-opted-in")
		return
	}
	if !hmac.Equal([]byte(localMAC), []byte(info.P2PChannelBinding)) {
		log.Warn("direct P2P channel binding mismatch; keeping application-layer AES-GCM enabled")
		log.Infof("p2p-single-encrypt fallback to AES-GCM: reason=channel-binding-mismatch")
		return
	}
	c.peerP2PSingleEncryptOffered = true
}

// activateReceiverP2PSingleEncrypt activates single-encryption on the receiver
// right before sending RemoteFileRequest, returning the confirmation MAC and
// feature list to send back to the sender.
func (c *Client) activateReceiverP2PSingleEncrypt() (features []string, bindingMAC string) {
	features = []string{perFileCompressionFeature}
	c.p2pSingleEncryptActive.Store(false)
	if !c.peerP2PSingleEncryptOffered {
		return features, ""
	}
	localMAC, ok, reason := c.p2pChannelBindingMACWithReason()
	if !ok {
		log.Infof("p2p-single-encrypt fallback to AES-GCM: reason=%s", reason)
		return features, ""
	}
	c.p2pSingleEncryptActive.Store(true)
	log.Infof("p2p-single-encrypt active (channel-bound direct QUIC, app AES-GCM bypassed)")
	return append(features, p2pSingleEncryptFeature), localMAC
}

// activateSenderP2PSingleEncrypt verifies the receiver's RemoteFileRequest
// confirmation and activates single-encryption on the sender before data workers start.
func (c *Client) activateSenderP2PSingleEncrypt(req RemoteFileRequest) {
	c.p2pSingleEncryptActive.Store(false)
	if !c.Options.P2PSingleEncrypt {
		return
	}
	localMAC, ok, reason := c.p2pChannelBindingMACWithReason()
	if !ok {
		log.Infof("p2p-single-encrypt fallback to AES-GCM: reason=%s", reason)
		return
	}
	if !supportsFeature(req.Features, p2pSingleEncryptFeature) || req.P2PChannelBinding == "" {
		log.Infof("p2p-single-encrypt fallback to AES-GCM: reason=peer-not-opted-in")
		return
	}
	if !hmac.Equal([]byte(localMAC), []byte(req.P2PChannelBinding)) {
		log.Warn("direct P2P channel binding mismatch from receiver; keeping application-layer AES-GCM enabled")
		log.Infof("p2p-single-encrypt fallback to AES-GCM: reason=channel-binding-mismatch")
		return
	}
	c.p2pSingleEncryptActive.Store(true)
	log.Infof("p2p-single-encrypt active (channel-bound direct QUIC, app AES-GCM bypassed)")
}
