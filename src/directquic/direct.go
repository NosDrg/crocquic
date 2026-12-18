// Package directquic establishes a UDP-only ICE path, then mutually pinned QUIC.
// Offers and answers must travel on croc's PAKE-authenticated control channel.
package directquic

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/stdnet"
	quic "github.com/quic-go/quic-go"
	"github.com/schollz/croc/v11/src/benchmetrics"
	log "github.com/schollz/croc/v11/src/logger"
	"github.com/schollz/croc/v11/src/quictransport"
	"golang.org/x/crypto/hkdf"
)

const (
	ALPN      = "croc-file-direct/1"
	maxSignal = 16 * 1024

	// DefaultPunchTimeout bounds the direct ICE connectivity-check and QUIC
	// handshake window so symmetric NAT or firewalled paths fall back to relay
	// quickly without stalling transfers.
	DefaultPunchTimeout = 1800 * time.Millisecond

	// defaultSTUNGatherTimeout caps UDP STUN reflexive candidate gathering so
	// unreachable STUN servers cannot add multi-second fallback stalls.
	defaultSTUNGatherTimeout = 800 * time.Millisecond

	PunchReasonTimeoutSymmetricNAT = "timeout/symmetric-nat"
	PunchReasonUnreachable         = "unreachable"
	PunchReasonPeerUnsupported     = "peer-unsupported"
)

// PunchError wraps a direct P2P hole-punching failure with a concise
// classification reason for diagnostics and automatic relay fallback.
type PunchError struct {
	Reason string
	Err    error
}

func (e PunchError) Error() string {
	return fmt.Sprintf("direct P2P punch failed (%s): %v", e.Reason, e.Err)
}

func (e PunchError) Unwrap() error { return e.Err }

// ClassifyPunchFailure returns a concise diagnostic reason for a direct punch
// failure ("timeout/symmetric-nat", "unreachable", or "peer-unsupported").
func ClassifyPunchFailure(err error) string {
	if err == nil {
		return ""
	}
	var pe PunchError
	if errors.As(err, &pe) && pe.Reason != "" {
		return pe.Reason
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return PunchReasonTimeoutSymmetricNAT
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return PunchReasonTimeoutSymmetricNAT
	}
	return PunchReasonUnreachable
}

type Config struct {
	Network            transport.Net
	Streams            int
	STUN               string
	BindIP             string
	Interface          string
	IncludeLoopback    bool
	PunchTimeout       time.Duration
	ObservedCandidates []Candidate
	CongestionControl  string
}

func (c Config) effectivePunchTimeout() time.Duration {
	if c.PunchTimeout > 0 {
		return c.PunchTimeout
	}
	return DefaultPunchTimeout
}

type Signal struct {
	Version            int         `json:"v"`
	ID                 string      `json:"id"`
	Ufrag              string      `json:"u"`
	Password           string      `json:"p"`
	Candidates         []string    `json:"c"`
	ObservedCandidates []Candidate `json:"oc,omitempty"`
	Pin                string      `json:"pin"`
	Streams            int         `json:"n"`
}
type envelope struct {
	Payload json.RawMessage `json:"payload"`
	MAC     string          `json:"mac"`
}
type AuthenticationError struct{ Err error }

func (e AuthenticationError) Error() string {
	return "direct QUIC authentication failed: " + e.Err.Error()
}
func (e AuthenticationError) Unwrap() error { return e.Err }

type Bundle struct {
	Connections []net.Conn
	conn        *quic.Conn
	agent       *ice.Agent
	tr          *quic.Transport
	once        sync.Once
}

func (b *Bundle) Close() error {
	b.once.Do(func() {
		for _, c := range b.Connections {
			_ = c.Close()
		}
		if b.conn != nil {
			_ = b.conn.CloseWithError(0, "transfer complete")
		}
		if b.tr != nil {
			_ = b.tr.Close()
		}
		if b.agent != nil {
			_ = b.agent.Close()
		}
	})
	return nil
}

type Listener struct {
	agent             *ice.Agent
	udpNet            *udpOnlyNet
	cert              tls.Certificate
	signal            Signal
	key               []byte
	offer             string
	answer            chan Signal
	punchTimeout      time.Duration
	congestionControl string
	once              sync.Once
	mu                sync.Mutex
	answered          bool
	closed            bool
	bundle            *Bundle
}

func sign(key []byte, s Signal) (string, error) {
	payload, e := json.Marshal(s)
	if e != nil {
		return "", e
	}
	mac := hmac.New(sha256.New, signalKey(key))
	_, _ = mac.Write(payload)
	b, e := json.Marshal(envelope{Payload: payload, MAC: base64.RawURLEncoding.EncodeToString(mac.Sum(nil))})
	if len(b) > maxSignal {
		return "", errors.New("ICE signaling exceeds limit")
	}
	return string(b), e
}
func signalKey(key []byte) []byte {
	out := make([]byte, 32)
	_, _ = io.ReadFull(hkdf.New(sha256.New, key, nil, []byte("croc/quic/ice-signaling/v1")), out)
	return out
}
func Parse(raw string, key []byte) (Signal, error) {
	var s Signal
	if len(raw) > maxSignal || len(key) < 16 {
		return s, AuthenticationError{errors.New("invalid signaling size or key")}
	}
	var env envelope
	if e := json.Unmarshal([]byte(raw), &env); e != nil {
		return s, AuthenticationError{errors.New("invalid signaling envelope")}
	}
	tag, e := base64.RawURLEncoding.DecodeString(env.MAC)
	mac := hmac.New(sha256.New, signalKey(key))
	_, _ = mac.Write(env.Payload)
	if e != nil || !hmac.Equal(tag, mac.Sum(nil)) {
		return s, AuthenticationError{errors.New("invalid signaling MAC")}
	}
	if e = json.Unmarshal(env.Payload, &s); e != nil {
		return s, e
	}
	if s.Version != 1 || len(s.ID) != 32 || len(s.Ufrag) < 4 || len(s.Ufrag) > 256 || len(s.Password) < 22 || len(s.Password) > 256 || s.Streams < 1 || s.Streams > 8 || len(s.Candidates) > 64 {
		return s, AuthenticationError{errors.New("invalid signaling fields")}
	}
	pin, e := hex.DecodeString(s.Pin)
	if e != nil || len(pin) != 32 {
		return s, AuthenticationError{errors.New("invalid certificate pin")}
	}
	for _, raw := range s.Candidates {
		if len(raw) > 2048 {
			return s, errors.New("ICE candidate exceeds limit")
		}
		c, e := ice.UnmarshalCandidate(raw)
		if e != nil {
			return s, e
		}
		if c.NetworkType() != ice.NetworkTypeUDP4 && c.NetworkType() != ice.NetworkTypeUDP6 {
			return s, errors.New("only UDP ICE candidates are allowed")
		}
		ip := net.ParseIP(c.Address())
		if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || c.Port() < 1 || c.Port() > 65535 {
			return s, errors.New("invalid candidate endpoint")
		}
	}
	if len(s.ObservedCandidates) > 0 {
		if err := ValidateCandidates(s.ObservedCandidates); err != nil {
			return s, err
		}
	}
	return s, nil
}
func identity() (tls.Certificate, string, error) {
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return tls.Certificate{}, "", e
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return tls.Certificate{}, "", e
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "croc ephemeral peer"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(2 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if e != nil {
		return tls.Certificate{}, "", e
	}
	pin := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, hex.EncodeToString(pin[:]), nil
}
func pinned(cert tls.Certificate, pin string, server bool) *tls.Config {
	verify := func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) != 1 {
			return AuthenticationError{errors.New("peer certificate missing")}
		}
		sum := sha256.Sum256(raw[0])
		expected, e := hex.DecodeString(pin)
		if e != nil || !hmac.Equal(sum[:], expected) {
			return AuthenticationError{errors.New("certificate pin mismatch")}
		}
		leaf, e := x509.ParseCertificate(raw[0])
		if e != nil {
			return e
		}
		if now := time.Now(); now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			return AuthenticationError{errors.New("peer certificate expired")}
		}
		return nil
	}
	// PKI is replaced only for this ephemeral direct connection by an exact
	// certificate pin delivered inside the authenticated PAKE control channel.
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, NextProtos: []string{ALPN}, VerifyPeerCertificate: verify}
	if server {
		cfg.ClientAuth = tls.RequireAnyClientCert
	} else {
		cfg.InsecureSkipVerify = true
	}
	return cfg
}
func iceCandidateOrderRank(ip net.IP) int {
	if ip == nil {
		return 3
	}
	if isPrivateIPv4(ip) {
		return 0
	}
	if ip.To4() != nil {
		return 1
	}
	return 2
}

// prioritizeRemoteHostCandidate adjusts remote host candidate priority so
// private IPv4 LAN candidates take precedence over Global IPv6 when both are
// reachable, while keeping IPv6 host candidates above srflx for pure-IPv6 fallback.
func prioritizeRemoteHostCandidate(c ice.Candidate) ice.Candidate {
	if c == nil || c.Type() != ice.CandidateTypeHost {
		return c
	}
	ip := net.ParseIP(c.Address())
	if ip == nil {
		return c
	}
	var desiredPrio uint32
	switch {
	case isPrivateIPv4(ip):
		// Highest host preference (typePref=126, localPref=65535, component=1).
		desiredPrio = (126 << 24) | (65535 << 8) | 255
	case ip.To4() != nil:
		// Public/loopback IPv4 host above IPv6 host.
		desiredPrio = (126 << 24) | (65000 << 8) | 255
	default:
		// IPv6 host below IPv4 host, still well above srflx (100<<24) so
		// pure-IPv6 paths remain fully functional when IPv4 is unavailable.
		desiredPrio = (126 << 24) | (32768 << 8) | 255
	}
	adjusted, err := ice.NewCandidateHost(&ice.CandidateHostConfig{
		Network:    c.NetworkType().String(),
		Address:    c.Address(),
		Port:       c.Port(),
		Component:  c.Component(),
		Priority:   desiredPrio,
		Foundation: c.Foundation(),
	})
	if err != nil || adjusted == nil {
		return c
	}
	return adjusted
}

func agent(ctx context.Context, c Config) (*ice.Agent, *udpOnlyNet, Signal, error) {
	var urls []*stun.URI
	if c.STUN != "" {
		u, e := stun.ParseURI(c.STUN)
		if e != nil {
			return nil, nil, Signal{}, e
		}
		if u.Scheme != stun.SchemeTypeSTUN || u.Proto != stun.ProtoTypeUDP {
			return nil, nil, Signal{}, errors.New("STUN must use UDP")
		}
		urls = []*stun.URI{u}
	}
	timeout := defaultSTUNGatherTimeout
	cfg := &ice.AgentConfig{
		Urls:              urls,
		NetworkTypes:      []ice.NetworkType{ice.NetworkTypeUDP4, ice.NetworkTypeUDP6},
		CandidateTypes:    []ice.CandidateType{ice.CandidateTypeHost, ice.CandidateTypeServerReflexive},
		IncludeLoopback:   c.IncludeLoopback,
		MulticastDNSMode:  ice.MulticastDNSModeDisabled,
		STUNGatherTimeout: &timeout,
		DisableActiveTCP:  true,
		InterfaceFilter: func(name string) bool {
			if isDisallowedTunnelInterface(name) {
				return false
			}
			if c.Interface != "" && c.BindIP == "" && !strings.EqualFold(name, c.Interface) {
				return false
			}
			return true
		},
		IPFilter: func(ip net.IP) bool {
			return !isDisallowedTunnelIP(ip)
		},
		RemoteIPFilter: func(ip net.IP) bool {
			return !isDisallowedTunnelIP(ip)
		},
	}
	if c.Network != nil {
		cfg.Net = c.Network
	}
	if c.BindIP != "" {
		n, err := newExplicitNet(c.BindIP)
		if err != nil {
			return nil, nil, Signal{}, err
		}
		cfg.Net = n
		if net.ParseIP(c.BindIP).IsLoopback() {
			cfg.IncludeLoopback = true
		}
	}
	if cfg.Net == nil {
		n, err := stdnet.NewNet()
		if err != nil {
			return nil, nil, Signal{}, fmt.Errorf("enumerating UDP interfaces: %w", err)
		}
		cfg.Net = n
	}
	udpNet := &udpOnlyNet{Net: cfg.Net}
	cfg.Net = udpNet
	a, e := ice.NewAgent(cfg)
	if e != nil {
		return nil, nil, Signal{}, e
	}
	done := make(chan struct{})
	var once sync.Once
	if e = a.OnCandidate(func(c ice.Candidate) {
		if c == nil {
			once.Do(func() { close(done) })
		}
	}); e != nil {
		_ = a.Close()
		return nil, nil, Signal{}, e
	}
	if e = a.GatherCandidates(); e != nil {
		_ = a.Close()
		return nil, nil, Signal{}, e
	}
	gatherWait := min(time.Second, c.effectivePunchTimeout())
	timer := time.NewTimer(gatherWait)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	case <-ctx.Done():
		_ = a.Close()
		return nil, nil, Signal{}, ctx.Err()
	}
	u, p, e := a.GetLocalUserCredentials()
	if e != nil {
		_ = a.Close()
		return nil, nil, Signal{}, e
	}
	cs, e := a.GetLocalCandidates()
	if e != nil {
		_ = a.Close()
		return nil, nil, Signal{}, e
	}
	slices.SortStableFunc(cs, func(a, b ice.Candidate) int {
		ra := iceCandidateOrderRank(net.ParseIP(a.Address()))
		rb := iceCandidateOrderRank(net.ParseIP(b.Address()))
		if ra != rb {
			return ra - rb
		}
		return 0
	})
	s := Signal{Version: 1, Ufrag: u, Password: p, Streams: c.Streams}
	for _, candidate := range cs {
		if len(s.Candidates) == 64 {
			break
		}
		if ip := net.ParseIP(candidate.Address()); isDisallowedTunnelIP(ip) {
			log.Debugf("directquic: omitting disallowed local tunnel candidate %s", candidate.Address())
			continue
		}
		s.Candidates = append(s.Candidates, candidate.Marshal())
	}
	if len(c.ObservedCandidates) > 0 {
		if err := ValidateCandidates(c.ObservedCandidates); err == nil {
			for _, oc := range c.ObservedCandidates {
				host, _, splitErr := net.SplitHostPort(oc.Addr)
				if splitErr != nil {
					continue
				}
				if ip := net.ParseIP(strings.Trim(host, "[]")); isDisallowedTunnelIP(ip) {
					log.Debugf("directquic: omitting disallowed observed tunnel candidate %s", oc.Addr)
					continue
				}
				s.ObservedCandidates = append(s.ObservedCandidates, oc)
			}
		}
	}
	return a, udpNet, s, nil
}
func Listen(ctx context.Context, key []byte, c Config) (*Listener, error) {
	a, udpNet, s, e := agent(ctx, c)
	if e != nil {
		return nil, e
	}
	cert, pin, e := identity()
	if e != nil {
		_ = a.Close()
		return nil, e
	}
	id := make([]byte, 16)
	if _, e = rand.Read(id); e != nil {
		_ = a.Close()
		return nil, e
	}
	s.ID = hex.EncodeToString(id)
	s.Pin = pin
	raw, e := sign(key, s)
	if e != nil {
		_ = a.Close()
		return nil, e
	}
	return &Listener{agent: a, udpNet: udpNet, cert: cert, signal: s, key: append([]byte(nil), key...), offer: raw, answer: make(chan Signal, 1), punchTimeout: c.effectivePunchTimeout(), congestionControl: c.CongestionControl}, nil
}
func (l *Listener) Offer() string { return l.offer }
func (l *Listener) Answer(raw string) error {
	s, e := Parse(raw, l.key)
	if e != nil {
		return e
	}
	if s.ID != l.signal.ID || s.Streams != l.signal.Streams {
		return AuthenticationError{errors.New("stale ICE answer")}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return net.ErrClosed
	}
	if l.answered {
		return AuthenticationError{errors.New("duplicate ICE answer")}
	}
	l.answered = true
	l.answer <- s
	return nil
}
func addCandidates(a *ice.Agent, s Signal) (int, error) {
	seen := make(map[string]struct{}, len(s.Candidates)+len(s.ObservedCandidates))
	parsed := make([]ice.Candidate, 0, len(s.Candidates))
	for _, raw := range s.Candidates {
		c, e := ice.UnmarshalCandidate(raw)
		if e != nil {
			return 0, e
		}
		ip := net.ParseIP(c.Address())
		if isDisallowedTunnelIP(ip) {
			log.Debugf("directquic: dropping disallowed tunnel remote candidate %s:%d", c.Address(), c.Port())
			continue
		}
		parsed = append(parsed, prioritizeRemoteHostCandidate(c))
	}
	slices.SortStableFunc(parsed, func(a, b ice.Candidate) int {
		ra := iceCandidateOrderRank(net.ParseIP(a.Address()))
		rb := iceCandidateOrderRank(net.ParseIP(b.Address()))
		if ra != rb {
			return ra - rb
		}
		return 0
	})
	added := 0
	for _, c := range parsed {
		seen[net.JoinHostPort(c.Address(), fmt.Sprintf("%d", c.Port()))] = struct{}{}
		if e := a.AddRemoteCandidate(c); e != nil {
			return added, e
		}
		added++
	}
	for _, oc := range s.ObservedCandidates {
		if _, dup := seen[oc.Addr]; dup {
			continue
		}
		host, portStr, err := net.SplitHostPort(oc.Addr)
		if err != nil {
			continue
		}
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if isDisallowedTunnelIP(ip) {
			log.Debugf("directquic: dropping disallowed tunnel observed candidate %s", oc.Addr)
			continue
		}
		var port int
		if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil || port < 1 || port > 65535 {
			continue
		}
		var cand ice.Candidate
		var candErr error
		switch oc.Type {
		case CandidateHost:
			cand, candErr = ice.NewCandidateHost(&ice.CandidateHostConfig{
				Network:   "udp",
				Address:   host,
				Port:      port,
				Component: 1,
				Priority:  uint32(max(oc.Priority, 1)),
			})
			if candErr == nil && cand != nil {
				cand = prioritizeRemoteHostCandidate(cand)
			}
		case CandidateSrflx:
			relAddr := "0.0.0.0"
			if ip != nil && ip.To4() == nil {
				relAddr = "::"
			}
			cand, candErr = ice.NewCandidateServerReflexive(&ice.CandidateServerReflexiveConfig{
				Network:   "udp",
				Address:   host,
				Port:      port,
				Component: 1,
				Priority:  uint32(max(oc.Priority, 1)),
				RelAddr:   relAddr,
				RelPort:   0,
			})
		default:
			continue
		}
		if candErr != nil || cand == nil {
			continue
		}
		seen[oc.Addr] = struct{}{}
		if err := a.AddRemoteCandidate(cand); err != nil {
			return added, err
		}
		added++
	}
	return added, nil
}
func (l *Listener) Accept(ctx context.Context) (*Bundle, error) {
	timeout := l.punchTimeout
	if timeout <= 0 {
		timeout = DefaultPunchTimeout
	}
	setup, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var answer Signal
	select {
	case answer = <-l.answer:
	case <-setup.Done():
		return nil, PunchError{Reason: ClassifyPunchFailure(setup.Err()), Err: setup.Err()}
	}
	added, e := addCandidates(l.agent, answer)
	if e != nil {
		return nil, e
	}
	if added == 0 {
		return nil, PunchError{Reason: PunchReasonUnreachable, Err: errors.New("no viable remote direct UDP candidates")}
	}
	ic, e := l.agent.Dial(setup, answer.Ufrag, answer.Password)
	if e != nil {
		if setupErr := setup.Err(); setupErr != nil {
			e = fmt.Errorf("%w: %w", setupErr, e)
		}
		return nil, PunchError{Reason: ClassifyPunchFailure(e), Err: e}
	}

	pc := benchmetrics.WrapPacketConn(&packetConn{Conn: ic, udpNet: l.udpNet})
	tr := &quic.Transport{Conn: pc}

	ln, e := tr.Listen(pinned(l.cert, answer.Pin, true), quictransport.OptionsWithCongestionControl(l.congestionControl))
	if e != nil {
		_ = tr.Close()
		_ = ic.Close()
		return nil, PunchError{Reason: ClassifyPunchFailure(e), Err: e}
	}
	defer ln.Close()
	qc, e := ln.Accept(setup)
	if e != nil {
		_ = tr.Close()
		_ = ic.Close()
		return nil, classify(e)
	}
	b := &Bundle{conn: qc, agent: l.agent, tr: tr, Connections: make([]net.Conn, l.signal.Streams)}
	for range l.signal.Streams {
		s, e := qc.AcceptStream(setup)
		if e != nil {
			_ = b.Close()
			return nil, e
		}
		_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))
		var idx [2]byte
		if _, e = io.ReadFull(s, idx[:]); e != nil {
			_ = b.Close()
			return nil, e
		}
		i := int(binary.BigEndian.Uint16(idx[:]))
		if i >= len(b.Connections) || b.Connections[i] != nil {
			_ = b.Close()
			return nil, AuthenticationError{errors.New("invalid direct stream index")}
		}
		_ = s.SetReadDeadline(time.Time{})
		b.Connections[i] = quictransport.Wrap(s, qc)
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		_ = b.Close()
		return nil, net.ErrClosed
	}
	l.bundle = b
	l.mu.Unlock()
	return b, nil
}
func (l *Listener) Close() error {
	l.once.Do(func() {
		l.mu.Lock()
		l.closed = true
		b := l.bundle
		l.mu.Unlock()
		if b != nil {
			_ = b.Close()
		} else {
			_ = l.agent.Close()
		}
	})
	return nil
}
func Dial(ctx context.Context, key []byte, raw string, c Config, sendAnswer func(string) error) (*Bundle, error) {
	offer, e := Parse(raw, key)
	if e != nil {
		return nil, e
	}
	if len(offer.Candidates) == 0 && len(offer.ObservedCandidates) == 0 {
		return nil, PunchError{Reason: PunchReasonUnreachable, Err: errors.New("remote peer advertised no viable direct UDP candidates")}
	}
	c.Streams = offer.Streams
	a, udpNet, answer, e := agent(ctx, c)
	if e != nil {
		return nil, e
	}
	ok := false
	defer func() {
		if !ok {
			_ = a.Close()
		}
	}()
	cert, pin, e := identity()
	if e != nil {
		return nil, e
	}
	answer.ID = offer.ID
	answer.Pin = pin
	encoded, e := sign(key, answer)
	if e != nil {
		return nil, e
	}
	added, e := addCandidates(a, offer)
	if e != nil {
		return nil, e
	}
	if added == 0 {
		return nil, PunchError{Reason: PunchReasonUnreachable, Err: errors.New("no viable remote direct UDP candidates")}
	}
	if e = sendAnswer(encoded); e != nil {
		return nil, e
	}
	setup, cancel := context.WithTimeout(ctx, c.effectivePunchTimeout())
	defer cancel()
	ic, e := a.Accept(setup, offer.Ufrag, offer.Password)
	if e != nil {
		if setupErr := setup.Err(); setupErr != nil {
			e = fmt.Errorf("%w: %w", setupErr, e)
		}
		return nil, PunchError{Reason: ClassifyPunchFailure(e), Err: e}
	}

	pc := benchmetrics.WrapPacketConn(&packetConn{Conn: ic, udpNet: udpNet})
	tr := &quic.Transport{Conn: pc}

	qc, e := tr.Dial(setup, ic.RemoteAddr(), pinned(cert, offer.Pin, false), quictransport.OptionsWithCongestionControl(c.CongestionControl))
	if e != nil {
		_ = tr.Close()
		_ = ic.Close()
		return nil, classify(e)
	}
	b := &Bundle{conn: qc, agent: a, tr: tr}
	for i := 0; i < offer.Streams; i++ {
		s, e := qc.OpenStreamSync(setup)
		if e != nil {
			_ = b.Close()
			return nil, e
		}
		var idx [2]byte
		binary.BigEndian.PutUint16(idx[:], uint16(i))
		if _, e = s.Write(idx[:]); e != nil {
			_ = b.Close()
			return nil, e
		}
		b.Connections = append(b.Connections, quictransport.Wrap(s, qc))
	}
	ok = true
	return b, nil
}
func classify(e error) error {
	var te *quic.TransportError
	if errors.As(e, &te) && te.ErrorCode >= 0x100 && te.ErrorCode <= 0x1ff {
		return AuthenticationError{e}
	}
	return e
}

// ICE.Conn reads exactly one application datagram. ICE owns raw-socket reads.
type packetConn struct {
	*ice.Conn
	udpNet *udpOnlyNet
}

func (p *packetConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, e := p.Conn.Read(b)
	return n, p.RemoteAddr(), e
}
func (p *packetConn) WriteTo(b []byte, a net.Addr) (int, error) {
	if a.String() != p.RemoteAddr().String() {
		return 0, fmt.Errorf("unselected ICE peer")
	}
	return p.Conn.Write(b)
}
func (p *packetConn) SetReadBuffer(bytes int) error {
	if p.udpNet != nil {
		return p.udpNet.setReadBuffer(bytes)
	}
	return nil
}
func (p *packetConn) SetWriteBuffer(bytes int) error {
	if p.udpNet != nil {
		return p.udpNet.setWriteBuffer(bytes)
	}
	return nil
}

// Keep the packet abstraction explicit; no stream framing is added below QUIC.
var _ net.PacketConn = (*packetConn)(nil)
var _ interface {
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
} = (*packetConn)(nil)
