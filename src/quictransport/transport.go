// Package quictransport carries croc's existing framed protocol on multiplexed
// QUIC streams. Logical relay ports are channel identifiers, not TCP sockets.
package quictransport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
	"github.com/schollz/croc/v11/src/benchmetrics"
)

const (
	ALPN = "crocquic-file/2"

	// Flow-control windows tuned for high-RTT (~250ms) cross-continent links
	// while remaining memory-safe on a 500MB–1GB RAM relay VM.
	DefaultInitialStreamReceiveWindow     = 2 * 1024 * 1024  // 2 MiB
	DefaultMaxStreamReceiveWindow         = 8 * 1024 * 1024  // 8 MiB
	DefaultInitialConnectionReceiveWindow = 4 * 1024 * 1024  // 4 MiB
	DefaultMaxConnectionReceiveWindow     = 16 * 1024 * 1024 // 16 MiB
)

type Config struct {
	CAFile, CertFile, KeyFile, ServerName string
	CongestionControl                     string
}

// NormalizeCongestionControl validates and normalizes a QUIC congestion control
// algorithm name ("cubic" or "bbr"; empty defaults to "cubic").
func NormalizeCongestionControl(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "cubic":
		return "cubic", nil
	case "bbr":
		return "bbr", nil
	default:
		return "", fmt.Errorf("invalid congestion control %q: expected \"cubic\" or \"bbr\"", value)
	}
}

type poolEntry struct {
	ready     chan struct{}
	mu        sync.Mutex
	conn      *quic.Conn
	err       error
	remote    *net.UDPAddr
	transport *quic.Transport
	packet    net.PacketConn
	oldPaths  []*quic.Path
	oldTrs    []*quic.Transport
	oldPkts   []net.PacketConn
}
type Manager struct {
	mu                   sync.Mutex
	ctx                  context.Context
	cancel               context.CancelFunc
	clientTLS, serverTLS *tls.Config
	tokenStore           quic.TokenStore
	pools                map[string]*poolEntry
	routes               map[string]string
	server               *quic.Listener
	serverTransport      *quic.Transport
	serverPacket         net.PacketConn
	listeners            map[int]*virtualListener
	congestionControl    string
	closed               bool
}

var global struct {
	sync.RWMutex
	m *Manager
}

func Options() *quic.Config {
	return OptionsWithCongestionControl("")
}

// OptionsWithCongestionControl returns crocquic's tuned QUIC configuration
// with the requested congestion controller ("bbr" or default CUBIC).
func OptionsWithCongestionControl(cc string) *quic.Config {
	cfg := &quic.Config{
		Tracer:                         connectionTracer,
		HandshakeIdleTimeout:           10 * time.Second,
		MaxIdleTimeout:                 90 * time.Second,
		KeepAlivePeriod:                15 * time.Second,
		InitialStreamReceiveWindow:     DefaultInitialStreamReceiveWindow,
		MaxStreamReceiveWindow:         DefaultMaxStreamReceiveWindow,
		InitialConnectionReceiveWindow: DefaultInitialConnectionReceiveWindow,
		MaxConnectionReceiveWindow:     DefaultMaxConnectionReceiveWindow,
		MaxIncomingStreams:             64,
		MaxIncomingUniStreams:          0,
		Allow0RTT:                      true,
	}
	if strings.EqualFold(strings.TrimSpace(cc), "bbr") {
		cfg.CongestionControl = "bbr"
	}
	return cfg
}

// connectionTracer attaches a lightweight telemetry recorder for benchmetrics
// while preserving qlog file output when QLOGDIR is set.
func connectionTracer(ctx context.Context, isClient bool, connID quic.ConnectionID) qlogwriter.Trace {
	base := qlog.DefaultConnectionTracer(ctx, isClient, connID)
	if base == nil && os.Getenv("CROC_BENCH_CSV") == "" {
		return nil
	}
	return &benchTrace{base: base}
}

type benchTrace struct {
	base qlogwriter.Trace
}

func (t *benchTrace) AddProducer() qlogwriter.Recorder {
	var baseRec qlogwriter.Recorder
	if t.base != nil {
		baseRec = t.base.AddProducer()
	}
	return &benchRecorder{base: baseRec}
}

type benchRecorder struct {
	base qlogwriter.Recorder
}

func (r *benchRecorder) RecordEvent(ev qlogwriter.Event) {
	switch e := ev.(type) {
	case qlog.MetricsUpdated:
		benchmetrics.RecordMetrics(e.SmoothedRTT, e.LatestRTT, e.CongestionWindow)
	case *qlog.MetricsUpdated:
		if e != nil {
			benchmetrics.RecordMetrics(e.SmoothedRTT, e.LatestRTT, e.CongestionWindow)
		}
	case qlog.PacketLost:
		if !e.IsMTUProbePacket {
			benchmetrics.AddLostPacket()
		}
	case *qlog.PacketLost:
		if e != nil && !e.IsMTUProbePacket {
			benchmetrics.AddLostPacket()
		}
	}
	if r.base != nil {
		r.base.RecordEvent(ev)
	}
}

func (r *benchRecorder) Close() error {
	if r.base != nil {
		return r.base.Close()
	}
	return nil
}

// CongestionControl returns the normalized QUIC congestion control algorithm
// configured on this manager ("cubic" or "bbr").
func (m *Manager) CongestionControl() string {
	if m == nil || m.congestionControl == "" {
		return "cubic"
	}
	return m.congestionControl
}

func New(ctx context.Context, c Config) (*Manager, error) {
	cc, err := NormalizeCongestionControl(c.CongestionControl)
	if err != nil {
		return nil, err
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	if c.CAFile != "" {
		b, e := os.ReadFile(c.CAFile)
		if e != nil {
			return nil, e
		}
		if !roots.AppendCertsFromPEM(b) {
			return nil, errors.New("TLS CA file contains no certificates")
		}
	}
	m := &Manager{
		clientTLS: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			RootCAs:            roots,
			ServerName:         c.ServerName,
			NextProtos:         []string{ALPN},
			ClientSessionCache: tls.NewLRUClientSessionCache(64),
		},
		tokenStore:        quic.NewLRUTokenStore(64, 4),
		pools:             map[string]*poolEntry{},
		routes:            map[string]string{},
		listeners:         map[int]*virtualListener{},
		congestionControl: cc,
	}
	m.ctx, m.cancel = context.WithCancel(ctx)
	// A relay is untrusted. Automatic mode authenticates peers through PAKE,
	// rather than pretending a self-issued relay certificate has a public CA.
	// Explicit CA configuration (internal API/tests) still enforces full PKI.
	if c.CAFile == "" {
		m.clientTLS.InsecureSkipVerify = true // application peer authentication is mandatory
	}
	cert, err := ephemeralCertificate()
	if err != nil {
		m.cancel()
		return nil, err
	}
	m.serverTLS = &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{cert},
		NextProtos:             []string{ALPN},
		SessionTicketsDisabled: false,
	}

	if c.CertFile != "" || c.KeyFile != "" {
		cert, e := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
		if e != nil {
			return nil, e
		}
		m.serverTLS = &tls.Config{
			MinVersion:             tls.VersionTLS13,
			Certificates:           []tls.Certificate{cert},
			NextProtos:             []string{ALPN},
			SessionTicketsDisabled: false,
		}
	}
	return m, nil
}
func Enable(m *Manager) { global.Lock(); global.m = m; global.Unlock() }
func Current() *Manager { global.RLock(); defer global.RUnlock(); return global.m }
func Enabled() bool     { return Current() != nil }
func RegisterPorts(control string, ports []string) {
	if m := Current(); m != nil {
		m.RegisterPorts(control, ports)
	}
}
func (m *Manager) RegisterPorts(control string, ports []string) {
	host, _, err := net.SplitHostPort(control)
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range ports {
		m.routes[net.JoinHostPort(host, p)] = control
	}
}

func (m *Manager) Dial(ctx context.Context, address string) (net.Conn, error) {
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(m.ctx, cancel)
	defer stop()
	ctx = dialCtx
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	_, port, e := net.SplitHostPort(address)
	if e != nil {
		return nil, e
	}
	logical, e := strconv.Atoi(port)
	if e != nil || logical < 1 || logical > 65535 {
		return nil, errors.New("invalid relay channel")
	}
	m.mu.Lock()
	base := m.routes[address]
	if base == "" {
		base = address
	}
	entry := m.pools[base]
	var stale *poolEntry
	if entry != nil {
		select {
		case <-entry.ready:
			if entry.conn != nil && entry.conn.Context().Err() != nil {
				delete(m.pools, base)
				stale = entry
				entry = nil
			}
		default:
		}
	}
	fresh := entry == nil
	if fresh {
		entry = &poolEntry{ready: make(chan struct{})}
		m.pools[base] = entry
	}
	m.mu.Unlock()
	if stale != nil {
		stale.closeAll("stale connection")
	}
	if fresh {
		cfg := m.clientTLS.Clone()
		qcfg := OptionsWithCongestionControl(m.congestionControl)
		qcfg.TokenStore = m.tokenStore
		var remote *net.UDPAddr
		remote, entry.err = ResolveUDPAddr(ctx, "udp", base)
		if entry.err == nil {
			entry.remote = remote
			entry.packet, entry.err = dialDatagram(remote)
		}
		if entry.err == nil {
			entry.transport = &quic.Transport{Conn: entry.packet}
			if cfg.ServerName == "" {
				cfg.ServerName, _, _ = net.SplitHostPort(base)
			}
			// Use standard confirmed Dial (with TLS 1.3 session ticket cache and
			// QUIC TokenStore) rather than DialEarly so PAKE and TLSChannelBinding
			// never run on replayable 0-RTT early data.
			entry.conn, entry.err = entry.transport.Dial(ctx, remote, cfg, qcfg)
		}
		if entry.err != nil {
			if entry.transport != nil {
				_ = entry.transport.Close()
			}
			if entry.packet != nil {
				_ = entry.packet.Close()
			}
		}
		m.mu.Lock()
		closed := m.closed
		m.mu.Unlock()
		if closed && entry.conn != nil {
			_ = entry.conn.CloseWithError(0, "manager closed")
			_ = entry.transport.Close()
			_ = entry.packet.Close()
		}
		close(entry.ready)
	}
	select {
	case <-entry.ready:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if entry.err != nil {
		m.mu.Lock()
		if m.pools[base] == entry {
			delete(m.pools, base)
		}
		m.mu.Unlock()
		return nil, fmt.Errorf("QUIC dial %s: %w", base, entry.err)
	}
	stream, e := entry.conn.OpenStreamSync(ctx)
	if e != nil {
		return nil, e
	}
	fail := func(err error) (net.Conn, error) { stream.CancelRead(1); stream.CancelWrite(1); return nil, err }
	deadline, _ := ctx.Deadline()
	if !deadline.IsZero() {
		_ = stream.SetDeadline(deadline)
	}
	header := []byte{'c', 'r', 'q', '1', 0, 0}
	binary.BigEndian.PutUint16(header[4:], uint16(logical))
	if _, e = stream.Write(header); e != nil {
		return fail(e)
	}
	var ack [1]byte
	if _, e = io.ReadFull(stream, ack[:]); e != nil {
		return fail(e)
	}
	if ack[0] != 1 {
		return fail(errors.New("QUIC relay rejected logical channel"))
	}
	_ = stream.SetDeadline(time.Time{})
	return Wrap(stream, entry.conn), nil
}

// LocalAddr returns the actual UDP listener address, never a virtual channel.
func (m *Manager) LocalAddr() net.Addr {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.server == nil {
		return nil
	}
	return m.server.Addr()
}

// Bind reserves the actual UDP port before relay workers register virtual ports.
func (m *Manager) Bind(address string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return net.ErrClosed
	}
	if m.server != nil {
		return nil
	}
	if m.serverTLS == nil {
		return errors.New("QUIC server identity is unavailable")
	}
	udpAddress, e := ResolveUDPAddr(m.ctx, "udp", address)
	if e != nil {
		return e
	}
	packet, e := listenDatagram(m.ctx, udpAddress)
	if e != nil {
		return e
	}
	tr := &quic.Transport{Conn: packet}
	ln, e := tr.Listen(m.serverTLS, OptionsWithCongestionControl(m.congestionControl))
	if e != nil {
		_ = tr.Close()
		_ = packet.Close()
		return e
	}
	m.server = ln
	m.serverTransport = tr
	m.serverPacket = packet
	go m.accept()
	return nil
}
func (m *Manager) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	if network != "quic" {
		return nil, errors.New("listener requires the QUIC network")
	}
	_, p, e := net.SplitHostPort(address)
	if e != nil {
		return nil, e
	}
	port, e := strconv.Atoi(p)
	if e != nil {
		return nil, e
	}
	if e = m.Bind(address); e != nil {
		return nil, e
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.listeners[port]; ok {
		return nil, fmt.Errorf("QUIC logical port %d already registered", port)
	}
	l := &virtualListener{m: m, port: port, in: make(chan net.Conn, 32), done: make(chan struct{})}
	m.listeners[port] = l
	return l, nil
}
func (m *Manager) accept() {
	slots := make(chan struct{}, 128)
	for {
		conn, e := m.server.Accept(m.ctx)
		if e != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); m.serve(conn) }()
		default:
			_ = conn.CloseWithError(2, "relay busy")
		}
	}
}
func (m *Manager) serve(conn *quic.Conn) {
	for {
		stream, e := conn.AcceptStream(m.ctx)
		if e != nil {
			// Avoid sending an application error 0x0 close frame when the peer
			// connection is already closing or interrupted.
			if conn.Context().Err() == nil && m.ctx.Err() != nil {
				_ = conn.CloseWithError(0, "relay shutting down")
			}
			return
		}
		go m.route(conn, stream)
	}
}
func (m *Manager) route(conn *quic.Conn, s *quic.Stream) {
	_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))
	var head [6]byte
	if _, e := io.ReadFull(s, head[:]); e != nil || string(head[:4]) != "crq1" {
		s.CancelRead(1)
		s.CancelWrite(1)
		return
	}
	port := int(binary.BigEndian.Uint16(head[4:]))
	m.mu.Lock()
	l := m.listeners[port]
	m.mu.Unlock()
	if l == nil {
		_, _ = s.Write([]byte{0})
		s.CancelRead(1)
		_ = s.Close()
		return
	}
	_ = s.SetReadDeadline(time.Time{})
	c := Wrap(s, conn)
	_ = s.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, e := s.Write([]byte{1}); e != nil {
		_ = c.Close()
		return
	}
	_ = s.SetWriteDeadline(time.Time{})
	select {
	case l.in <- c:
	case <-l.done:
		_ = c.Close()
	case <-m.ctx.Done():
		_ = c.Close()
	}
}
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.cancel()
	server := m.server
	serverTransport := m.serverTransport
	serverPacket := m.serverPacket
	entries := make([]*poolEntry, 0, len(m.pools))
	for _, e := range m.pools {
		entries = append(entries, e)
	}
	ls := make([]*virtualListener, 0, len(m.listeners))
	for _, l := range m.listeners {
		ls = append(ls, l)
	}
	m.mu.Unlock()
	for _, l := range ls {
		_ = l.Close()
	}
	if server != nil {
		_ = server.Close()
	}
	if serverTransport != nil {
		_ = serverTransport.Close()
	}
	if serverPacket != nil {
		_ = serverPacket.Close()
	}
	for _, e := range entries {
		select {
		case <-e.ready:
			e.closeAll("client finished")
		default:
		}
	}
	return nil
}

func (e *poolEntry) closeAll(reason string) {
	e.mu.Lock()
	conn := e.conn
	tr := e.transport
	pkt := e.packet
	oldPaths := e.oldPaths
	oldTrs := e.oldTrs
	oldPkts := e.oldPkts
	e.oldPaths = nil
	e.oldTrs = nil
	e.oldPkts = nil
	e.mu.Unlock()

	if conn != nil {
		_ = conn.CloseWithError(0, reason)
	}
	for _, p := range oldPaths {
		if p != nil {
			_ = p.Close()
		}
	}
	if tr != nil {
		_ = tr.Close()
	}
	if pkt != nil {
		_ = pkt.Close()
	}
	for _, otr := range oldTrs {
		if otr != nil {
			_ = otr.Close()
		}
	}
	for _, opkt := range oldPkts {
		if opkt != nil {
			_ = opkt.Close()
		}
	}
}

// MigrateConnection performs an RFC 9000 active connection migration for the
// pooled QUIC connection to address by opening a fresh metered UDP socket,
// probing the new path (PATH_CHALLENGE/PATH_RESPONSE), and switching active
// traffic onto it without interrupting open streams.
func (m *Manager) MigrateConnection(ctx context.Context, address string) (net.Addr, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, net.ErrClosed
	}
	base := m.routes[address]
	if base == "" {
		base = address
	}
	entry := m.pools[base]
	m.mu.Unlock()
	if entry == nil {
		return nil, fmt.Errorf("no active QUIC connection for %s", base)
	}
	select {
	case <-entry.ready:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if entry.err != nil || entry.conn == nil {
		return nil, fmt.Errorf("QUIC connection for %s is not ready", base)
	}

	entry.mu.Lock()
	remote := entry.remote
	conn := entry.conn
	entry.mu.Unlock()
	if remote == nil {
		return nil, errors.New("missing remote UDP address for migration")
	}

	newPacket, err := dialDatagram(remote)
	if err != nil {
		return nil, fmt.Errorf("open migration UDP socket: %w", err)
	}
	newTr := &quic.Transport{Conn: newPacket}
	path, err := conn.AddPath(newTr)
	if err != nil {
		_ = newTr.Close()
		_ = newPacket.Close()
		return nil, fmt.Errorf("add QUIC migration path: %w", err)
	}
	if err := path.Probe(ctx); err != nil {
		_ = path.Close()
		_ = newTr.Close()
		_ = newPacket.Close()
		return nil, fmt.Errorf("probe QUIC migration path: %w", err)
	}
	if err := path.Switch(); err != nil {
		_ = path.Close()
		_ = newTr.Close()
		_ = newPacket.Close()
		return nil, fmt.Errorf("switch QUIC migration path: %w", err)
	}

	entry.mu.Lock()
	if entry.transport != nil {
		entry.oldTrs = append(entry.oldTrs, entry.transport)
	}
	if entry.packet != nil {
		entry.oldPkts = append(entry.oldPkts, entry.packet)
	}
	entry.oldPaths = append(entry.oldPaths, path)
	entry.transport = newTr
	entry.packet = newPacket
	entry.mu.Unlock()

	return newPacket.LocalAddr(), nil
}

// DropConnection closes and removes the pooled QUIC connection for address
// while preserving the Manager's TLS session ticket cache and QUIC TokenStore
// so the next Dial resumes quickly.
func (m *Manager) DropConnection(address string) {
	m.mu.Lock()
	base := m.routes[address]
	if base == "" {
		base = address
	}
	entry := m.pools[base]
	delete(m.pools, base)
	m.mu.Unlock()
	if entry != nil {
		select {
		case <-entry.ready:
			entry.closeAll("connection reset")
		default:
		}
	}
}

type virtualListener struct {
	m    *Manager
	port int
	in   chan net.Conn
	done chan struct{}
	once sync.Once
}

func (l *virtualListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.in:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	case <-l.m.ctx.Done():
		return nil, net.ErrClosed
	}
}
func (l *virtualListener) Close() error {
	l.once.Do(func() {
		close(l.done)
		l.m.mu.Lock()
		delete(l.m.listeners, l.port)
		l.m.mu.Unlock()
		for {
			select {
			case c := <-l.in:
				_ = c.Close()
			default:
				return
			}
		}
	})
	return nil
}
func (l *virtualListener) Addr() net.Addr { return &net.UDPAddr{IP: net.IPv4zero, Port: l.port} }

// StreamConn is a compatibility interface, not a TCP connection.
type StreamConn struct {
	s    *quic.Stream
	c    *quic.Conn
	once sync.Once
}

func Wrap(s *quic.Stream, c *quic.Conn) *StreamConn { return &StreamConn{s: s, c: c} }
func (c *StreamConn) Read(b []byte) (int, error) {
	n, err := c.s.Read(b)
	if n > 0 {
		// Count application-layer bytes read from the QUIC stream.
		benchmetrics.Global.StreamRxBytes.Add(uint64(n))
		if benchmetrics.Global.Role == "relay" {
			benchmetrics.MarkFirstByte()
		}
	}
	return n, err
}
func (c *StreamConn) Write(b []byte) (int, error) {
	n, err := c.s.Write(b)
	if n > 0 {
		// Count application-layer bytes written to the QUIC stream.
		benchmetrics.Global.StreamTxBytes.Add(uint64(n))
		if benchmetrics.Global.Role == "relay" {
			benchmetrics.MarkFirstByte()
		}
	}
	return n, err
}
func (c *StreamConn) Close() error {
	var err error
	c.once.Do(func() {
		c.s.CancelRead(0)
		if c.s.Context().Err() == nil {
			err = c.s.Close()
		}
	})
	return err
}
func (c *StreamConn) CloseWrite() error                  { return c.s.Close() }
func (c *StreamConn) LocalAddr() net.Addr                { return c.c.LocalAddr() }
func (c *StreamConn) RemoteAddr() net.Addr               { return c.c.RemoteAddr() }
func (c *StreamConn) SetDeadline(t time.Time) error      { return c.s.SetDeadline(t) }
func (c *StreamConn) SetReadDeadline(t time.Time) error  { return c.s.SetReadDeadline(t) }
func (c *StreamConn) SetWriteDeadline(t time.Time) error { return c.s.SetWriteDeadline(t) }

func (c *StreamConn) RelayCapabilityScope() string {
	state := c.c.ConnectionState().TLS
	b, err := state.ExportKeyingMaterial("croc-relay-capability-v1", nil, 16)
	if err != nil {
		return "unavailable"
	}
	return hex.EncodeToString(b)
}

// TLSConnectionState returns the underlying QUIC connection's TLS state.
func (c *StreamConn) TLSConnectionState() tls.ConnectionState {
	if c == nil || c.c == nil {
		return tls.ConnectionState{}
	}
	return c.c.ConnectionState().TLS
}

// TLSChannelBinding exports a 32-byte TLS 1.3 keying material binding unique
// to this QUIC connection, allowing direct P2P peers to detect a relay or LAN
// MITM before bypassing redundant application-layer AES-GCM.
func (c *StreamConn) TLSChannelBinding() ([]byte, error) {
	if c == nil || c.c == nil {
		return nil, errors.New("missing QUIC connection")
	}
	state := c.c.ConnectionState().TLS
	if !state.HandshakeComplete {
		return nil, errors.New("QUIC TLS handshake is not complete")
	}
	return state.ExportKeyingMaterial("croc-p2p-channel-binding-v1", nil, 32)
}
