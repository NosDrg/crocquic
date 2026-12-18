package croc

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/schollz/croc/v11/src/benchmetrics"
	"github.com/schollz/croc/v11/src/bundle"
	"github.com/schollz/croc/v11/src/comm"
	"github.com/schollz/croc/v11/src/directquic"
	log "github.com/schollz/croc/v11/src/logger"
	"github.com/schollz/croc/v11/src/message"
	"github.com/schollz/croc/v11/src/redact"
)

const (
	directFeature                  = "experimental-direct-v1"
	directRequiredFeature          = "experimental-direct-required-v1"
	directSetupTimeout             = 30 * time.Second
	directStatusReady              = "ready"
	directStatusFallback           = "fallback"
	selectedTransportDirect        = 1
	autoDirectThresholdBytes int64 = 128 * 1024 * 1024
	stagedRelayDelay               = 350 * time.Millisecond
	stagedSelectionTimeout         = 8 * time.Second
)

type directClientState struct {
	transport        directDataTransport
	peerCapable      bool
	peerRequired     bool
	offerReceived    bool
	transferBytes    atomic.Int64
	autoDecisionOnce sync.Once
	terminal         atomic.Bool
	bundleMu         sync.Mutex
	bundle           *directDataBundle
	prepareOnce      sync.Once
	prepareMu        sync.Mutex
	prepareReady     chan struct{}
	prepareCancel    context.CancelFunc
	prepared         any
	prepareErr       error
}

type directAttemptState struct {
	setupDone     chan struct{}
	setupOnce     sync.Once
	setupMu       sync.Mutex
	setupContext  context.Context
	setupCancel   context.CancelFunc
	setupDeadline time.Time
	pendingMu     sync.Mutex
	pending       *directDataBundle
	pendingCancel context.CancelFunc
	pendingReady  chan struct{}
	pendingOnce   sync.Once
	pendingClosed bool
	statusOnce    sync.Once
	statusErr     error
}

var errDirectSetupFinished = errors.New("Direct setup finished after transport selection")

func (a *transferAttemptState) beginDirectSetup(parent context.Context) (context.Context, context.CancelFunc, time.Time) {
	if a == nil {
		ctx, cancel := context.WithCancel(parent)
		return ctx, cancel, time.Now().Add(directSetupTimeout)
	}
	a.direct.setupMu.Lock()
	defer a.direct.setupMu.Unlock()
	if a.direct.setupContext == nil {
		a.direct.setupContext, a.direct.setupCancel = context.WithCancel(parent)
		a.direct.setupDeadline = time.Now().Add(directSetupTimeout)
	}
	return a.direct.setupContext, a.direct.setupCancel, a.direct.setupDeadline
}

func (a *transferAttemptState) setDirectPending(bundle *directDataBundle, cancel context.CancelFunc) error {
	if a == nil || bundle == nil {
		if bundle != nil {
			_ = bundle.Close()
		}
		if cancel != nil {
			cancel()
		}
		return errors.New("Direct returned an empty connection")
	}
	a.direct.pendingMu.Lock()
	defer a.direct.pendingMu.Unlock()
	if a.direct.pendingClosed {
		_ = bundle.Close()
		if cancel != nil {
			cancel()
		}
		return errDirectSetupFinished
	}
	if a.direct.pending != nil {
		_ = bundle.Close()
		if cancel != nil {
			cancel()
		}
		return errors.New("duplicate pending Direct connection")
	}
	a.direct.pending = bundle
	a.direct.pendingCancel = cancel
	ready := a.directPendingReady()
	a.direct.pendingOnce.Do(func() { close(ready) })
	return nil
}

func (a *transferAttemptState) directPendingReady() chan struct{} {
	a.direct.setupMu.Lock()
	defer a.direct.setupMu.Unlock()
	if a.direct.pendingReady == nil {
		a.direct.pendingReady = make(chan struct{})
	}
	return a.direct.pendingReady
}

func (a *transferAttemptState) takeDirectPending() (*directDataBundle, context.CancelFunc) {
	if a == nil {
		return nil, nil
	}
	a.direct.pendingMu.Lock()
	defer a.direct.pendingMu.Unlock()
	bundle, cancel := a.direct.pending, a.direct.pendingCancel
	a.direct.pending = nil
	a.direct.pendingCancel = nil
	return bundle, cancel
}

func (a *transferAttemptState) closeDirectPending() {
	if a == nil {
		return
	}
	a.direct.pendingMu.Lock()
	bundle, cancel := a.direct.pending, a.direct.pendingCancel
	a.direct.pending = nil
	a.direct.pendingCancel = nil
	a.direct.pendingClosed = true
	a.direct.pendingMu.Unlock()
	if bundle != nil {
		_ = bundle.Close()
	}
	if cancel != nil {
		cancel()
	}
}

func (a *transferAttemptState) sendDirectStatus(control *comm.Comm, key []byte, status string) error {
	if a == nil || control == nil {
		return errors.New("Direct status control connection is unavailable")
	}
	a.direct.statusOnce.Do(func() {
		a.direct.statusErr = message.Send(control, key, message.Message{
			Type:    message.TypeDirectStatus,
			Message: status,
		})
	})
	return a.direct.statusErr
}

func (a *transferAttemptState) finishDirectSetup() {
	if a == nil || a.direct.setupDone == nil {
		return
	}
	a.direct.setupOnce.Do(func() { close(a.direct.setupDone) })
}

func (a *transferAttemptState) cancelDirectSetup() {
	if a == nil {
		return
	}
	a.direct.setupMu.Lock()
	cancel := a.direct.setupCancel
	a.direct.setupMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (c *Client) activateSecureChannel(attempt *transferAttemptState) (err error) {
	log.Debug("PAKE key confirmation succeeded")
	if err := c.configureQUICChannel(); err != nil {
		return err
	}
	if !c.Options.IsSender {
		c.setReceiveStatus(receiveStatusOpeningTransferChannels)
	}
	localDirect := c.localDirectSupported()
	if !c.Options.IsSender && c.peerRequiresDirect() && !localDirect {
		return fmt.Errorf("peer requires Direct, but Direct is disabled or unavailable locally")
	}
	if c.Options.Transport == TransportDirect && !c.direct.peerCapable {
		return fmt.Errorf("--transport direct requires a QUIC-capable peer")
	}
	if localDirect && c.direct.peerCapable {
		if c.Options.IsSender {
			if c.Options.Transport == TransportAuto && c.peerStagedTransport && !c.Options.UseQUIC {
				return c.activateStagedTransportSender(attempt)
			}
			return c.activateDirectSender(attempt)
		}
		c.watchDirectSelection(attempt)
		return nil
	}
	log.Debug("selected QUIC relay data transport")
	return c.activateRelayDataChannels(attempt)
}

func (c *Client) pakeFeatures() []string {
	features := []string{inlinePeerMetadataFeature, progressiveFileHashFeature, chunkedFileInfoFeature, stagedTransportFeature, implicitDirectReadyFeature, bundle.Feature, bundle.NativeFeature}
	if c.Options.UseQUIC {
		filtered := []string{"file-quic-v1"}
		for _, f := range features {
			if f != stagedTransportFeature && f != implicitDirectReadyFeature {
				filtered = append(filtered, f)
			}
		}
		features = filtered
	}
	if !c.localDirectSupported() {
		return features
	}
	features = append(features, directFeature)
	if c.Options.IsSender && c.Options.Transport == TransportDirect {
		features = append(features, directRequiredFeature)
	}
	return features
}

func (c *Client) localDirectSupported() bool {
	if c.Options.RelayOnly || c.Options.Transport == TransportRelay || (c.Options.OnlyLocal && !c.Options.UseQUIC) || !c.dataTransport().Available() {
		return false
	}
	if !c.Options.IsSender || c.Options.Transport == TransportDirect {
		return true
	}
	return c.autoDirectEligible()
}

func (c *Client) directFallbackAllowed() bool {
	if c.Options.IsSender {
		return c.Options.Transport == TransportAuto
	}
	return !c.peerRequiresDirect()
}

func (c *Client) autoDirectEligible() bool {
	transferBytes := c.direct.transferBytes.Load()
	eligible := c.Options.UseQUIC || transferBytes >= autoDirectThresholdBytes
	c.direct.autoDecisionOnce.Do(func() {
		selected := TransportRelay
		if eligible {
			selected = TransportDirect
		}
		log.Debugf(
			"auto transport size decision: bytes=%d threshold=%d selected=%s",
			transferBytes,
			autoDirectThresholdBytes,
			selected,
		)
	})
	return eligible
}

func totalLogicalTransferSize(files []FileInfo) int64 {
	var total int64
	for _, file := range files {
		if file.Size <= 0 {
			continue
		}
		if file.Size > math.MaxInt64-total {
			return math.MaxInt64
		}
		total += file.Size
	}
	return total
}

func (c *Client) listenDirectData(ctx context.Context) (directDataListener, error) {
	if c.direct.prepareReady != nil {
		select {
		case <-c.direct.prepareReady:
			if c.direct.prepareErr != nil {
				return nil, c.direct.prepareErr
			}
			if transport, ok := c.dataTransport().(directPreparingTransport); ok {
				return transport.ListenPrepared(ctx, c.Key, c.directPathEvent, c.direct.prepared)
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return c.dataTransport().Listen(ctx, c.Key, c.directPathEvent)
}

func (c *Client) startDirectPreparation() {
	dataTransport := c.dataTransport()
	transport, ok := dataTransport.(directPreparingTransport)
	if !ok || !dataTransport.Available() || c.Options.RelayOnly || c.Options.Transport == TransportRelay || c.Options.OnlyLocal {
		return
	}
	if c.Options.Transport == TransportAuto && c.direct.transferBytes.Load() < autoDirectThresholdBytes {
		return
	}
	c.direct.prepareOnce.Do(func() {
		prepareCtx, prepareCancel := context.WithCancel(c.stop.ctx)
		c.direct.prepareMu.Lock()
		c.direct.prepareCancel = prepareCancel
		c.direct.prepareMu.Unlock()
		c.direct.prepareReady = make(chan struct{})
		go func() {
			defer close(c.direct.prepareReady)
			c.direct.prepared, c.direct.prepareErr = transport.Prepare(prepareCtx)
			if c.direct.prepareErr != nil {
				log.Debugf("Direct preparation failed: %v", c.direct.prepareErr)
				return
			}
			log.Debug("Direct bootstrap region prepared")
		}()
	})
}

func (c *Client) cancelDirectPreparation() {
	c.direct.prepareMu.Lock()
	cancel := c.direct.prepareCancel
	c.direct.prepareMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (c *Client) dialDirectData(ctx context.Context, offer string) (*directDataBundle, error) {
	return c.dataTransport().Dial(ctx, offer, c.Key, c.directPathEvent)
}

func (c *Client) validateDirectOffer(offer string) error {
	return c.dataTransport().ValidateOffer(offer, c.Key)
}

func (c *Client) peerRequiresDirect() bool {
	return c.direct.peerCapable && c.direct.peerRequired
}

func (c *Client) directPathEvent(status string) {
	if c.Options.UseQUIC {
		log.Debugf("QUIC direct: %s", status)
		return
	}
	log.Debugf("Direct transport: %s", status)
}

func (c *Client) directError(stage string, err error, tokenValue string) error {
	safeErr := redact.Error(err, tokenValue, c.Options.SharedSecret)
	if c.Options.UseQUIC {
		log.Debugf("QUIC direct %s failed: %v", stage, safeErr)
		return fmt.Errorf("QUIC direct %s: %w", stage, safeErr)
	}
	log.Debugf("Direct %s failed: %v", stage, safeErr)
	return fmt.Errorf("%w: %s: %w", ErrDirectConnection, stage, safeErr)
}

func (c *Client) installDirectBundle(bundle *directDataBundle, cleanup func(), attempt *transferAttemptState) error {
	if err := validateDirectBundle(bundle); err != nil {
		if bundle != nil {
			_ = bundle.Close()
		}
		if cleanup != nil {
			cleanup()
		}
		return err
	}
	bundle.addCleanup(cleanup)
	c.closeDirectBundle()
	if c.Options.UseQUIC {
		log.Infof("QUIC committed data route=direct streams=%d", len(bundle.connections))
	}
	c.selectedDataTransport.Store(selectedTransportDirect)
	benchmetrics.SetMode("direct")
	benchmetrics.MarkHandshakeDone()
	c.replaceDataConnections(bundle.connections)
	c.direct.bundleMu.Lock()
	c.direct.bundle = bundle
	c.direct.bundleMu.Unlock()
	c.direct.terminal.Store(false)
	attempt.finishDirectSetup()
	if !c.Options.IsSender {
		for i := range bundle.connections {
			c.startReceiveData(i, c.connection(i+1), attempt)
		}
	}
	return nil
}

func (c *Client) closeDirectBundle() {
	c.direct.bundleMu.Lock()
	bundle := c.direct.bundle
	c.direct.bundle = nil
	c.direct.bundleMu.Unlock()
	if bundle != nil {
		_ = bundle.Close()
	}
}

func (c *Client) activateDirectSender(attempt *transferAttemptState) error {
	setupCtx, cancel, deadline := attempt.beginDirectSetup(c.stop.ctx)
	decisionDeadline := deadline.Add(-2 * time.Second)
	listenResult := make(chan directListenResult)
	go func() {
		listener, err := c.listenDirectData(setupCtx)
		result := directListenResult{listener: listener, err: err}
		select {
		case listenResult <- result:
		case <-setupCtx.Done():
			if listener != nil {
				_ = listener.Close()
			}
		}
	}()

	var listener directDataListener
	timer := time.NewTimer(max(time.Until(decisionDeadline), 0))
	select {
	case result := <-listenResult:
		timer.Stop()
		if result.err != nil {
			cancel()
			return c.selectRelayAfterDirectFailure("listener setup", result.err, "", attempt)
		}
		if result.listener == nil {
			cancel()
			return c.selectRelayAfterDirectFailure("listener setup", errors.New("empty listener"), "", attempt)
		}
		listener = result.listener
	case <-timer.C:
		cancel()
		return c.selectRelayAfterDirectFailure("listener setup", context.DeadlineExceeded, "", attempt)
	case <-c.stop.ctx.Done():
		timer.Stop()
		cancel()
		return c.directError("listener setup", c.stop.ctx.Err(), "")
	}

	tokenValue := listener.Offer()
	if err := c.validateDirectOffer(tokenValue); err != nil {
		_ = listener.Close()
		cancel()
		return c.selectRelayAfterDirectFailure("offer creation", err, tokenValue, attempt)
	}
	controlConn := c.connection(0).Connection()
	if err := controlConn.SetWriteDeadline(decisionDeadline); err != nil {
		_ = listener.Close()
		cancel()
		return c.directError("offer exchange", err, tokenValue)
	}
	if err := message.Send(c.connection(0), c.Key, message.Message{
		Type:    message.TypeDirectOffer,
		Message: tokenValue,
	}); err != nil {
		_ = listener.Close()
		cancel()
		return c.directError("offer exchange", err, tokenValue)
	}
	if err := controlConn.SetWriteDeadline(time.Now().Add(3 * time.Hour)); err != nil {
		_ = listener.Close()
		cancel()
		return c.directError("offer exchange", err, tokenValue)
	}

	acceptResult := make(chan directDialResult)
	go func() {
		bundle, err := listener.Accept(setupCtx)
		result := directDialResult{bundle: bundle, err: err}
		select {
		case acceptResult <- result:
		case <-setupCtx.Done():
			if bundle != nil {
				_ = bundle.Close()
			}
		}
	}()

	status, statusErr := c.receiveDirectStatus(decisionDeadline)
	if statusErr != nil {
		_ = listener.Close()
		cancel()
		return c.selectRelayAfterDirectFailure("peer readiness", statusErr, tokenValue, attempt)
	}
	if status == directStatusFallback {
		_ = listener.Close()
		cancel()
		return c.selectRelayAfterDirectFailure("peer connection", errors.New("peer could not establish Direct"), tokenValue, attempt)
	}
	if status != directStatusReady {
		_ = listener.Close()
		cancel()
		return fmt.Errorf("invalid Direct status %q", status)
	}

	timer = time.NewTimer(max(time.Until(decisionDeadline), 0))
	select {
	case result := <-acceptResult:
		timer.Stop()
		if result.err != nil {
			_ = listener.Close()
			cancel()
			return c.selectRelayAfterDirectFailure("peer connection", result.err, tokenValue, attempt)
		}
		if bundleErr := validateDirectBundle(result.bundle); bundleErr != nil {
			_ = listener.Close()
			cancel()
			return c.selectRelayAfterDirectFailure("peer connection", bundleErr, tokenValue, attempt)
		}
		if err := message.Send(c.connection(0), c.Key, message.Message{
			Type:    message.TypeTransportSelect,
			Message: string(TransportDirect),
		}); err != nil {
			_ = result.bundle.Close()
			_ = listener.Close()
			cancel()
			return c.directError("transport selection", err, tokenValue)
		}
		log.Debug("selected Direct data transport")
		cleanup := func() {
			_ = listener.Close()
			cancel()
		}
		if err := c.installDirectBundle(result.bundle, cleanup, attempt); err != nil {
			return err
		}
		return c.finishDataTransportActivation()
	case <-timer.C:
		_ = listener.Close()
		cancel()
		return c.selectRelayAfterDirectFailure("peer connection", context.DeadlineExceeded, tokenValue, attempt)
	case <-c.stop.ctx.Done():
		timer.Stop()
		_ = listener.Close()
		cancel()
		return c.directError("peer connection", c.stop.ctx.Err(), tokenValue)
	}
}

func (c *Client) receiveDirectStatus(deadline time.Time) (string, error) {
	for {
		payload, err := c.connection(0).ReceiveWithDeadline(deadline)
		if err != nil {
			return "", err
		}
		status, err := message.Decode(c.Key, payload)
		if err != nil {
			return "", directProtocolError{err: fmt.Errorf("invalid encrypted Direct status: %w", err)}
		}
		if status.Type == message.TypeQUICAnswer {
			if err := c.processQUICAnswer(status); err != nil {
				return "", err
			}
			continue
		}
		if status.Type == message.TypeError {
			return "", directProtocolError{err: fmt.Errorf("peer error: %s", status.Message)}
		}
		if status.Type != message.TypeDirectStatus {
			return "", directProtocolError{err: fmt.Errorf("expected Direct status, got %s", status.Type)}
		}
		return status.Message, nil
	}
}

func (c *Client) selectRelayAfterDirectFailure(stage string, setupErr error, tokenValue string, attempt *transferAttemptState) error {
	directErr := c.directError(stage, setupErr, tokenValue)
	var authErr directquic.AuthenticationError
	if errors.As(setupErr, &authErr) {
		return directErr
	}
	if _, ok := errors.AsType[directProtocolError](setupErr); ok {
		return directErr
	}
	if !c.directFallbackAllowed() {
		return directErr
	}
	reason := directquic.ClassifyPunchFailure(directErr)
	log.Infof("note: direct P2P punch failed (%s), falling back to relay", reason)
	log.Debugf("Direct QUIC setup failed; falling back to QUIC relay: %v", directErr)
	c.cancelDirectPreparation()
	attempt.closeDirectPending()
	attempt.cancelDirectSetup()
	if err := message.Send(c.connection(0), c.Key, message.Message{
		Type:    message.TypeTransportSelect,
		Message: string(TransportRelay),
	}); err != nil {
		return c.directError("relay fallback selection", err, tokenValue)
	}
	return c.activateRelayDataChannels(attempt)
}

func (c *Client) watchDirectSelection(attempt *transferAttemptState) {
	if attempt == nil || attempt.direct.setupDone == nil {
		return
	}
	_, _, deadline := attempt.beginDirectSetup(c.stop.ctx)
	go func() {
		fallbackAt := deadline
		if c.directFallbackAllowed() {
			fallbackAt = deadline.Add(-time.Second)
		}
		timer := time.NewTimer(max(time.Until(fallbackAt), 0))
		defer timer.Stop()
		select {
		case <-attempt.direct.setupDone:
			return
		case <-timer.C:
			attempt.cancelDirectSetup()
			if !c.directFallbackAllowed() {
				attempt.report(c.directError("transport selection", context.DeadlineExceeded, ""))
				return
			}
			log.Debug("Direct setup deadline approaching; requesting QUIC relay fallback")
			if err := attempt.sendDirectStatus(c.connection(0), c.Key, directStatusFallback); err != nil {
				attempt.report(c.directError("relay fallback request", err, ""))
				return
			}
			timer.Reset(max(time.Until(deadline), 0))
			select {
			case <-attempt.direct.setupDone:
				return
			case <-timer.C:
				attempt.report(c.directError("transport selection", context.DeadlineExceeded, ""))
			case <-c.stop.ctx.Done():
				return
			}
		case <-c.stop.ctx.Done():
			return
		}
	}()
}

func (c *Client) finishDirectReceiverDial(bundle *directDataBundle, cancel context.CancelFunc, tokenValue string, attempt *transferAttemptState) error {
	if err := attempt.setDirectPending(bundle, cancel); err != nil {
		if errors.Is(err, errDirectSetupFinished) {
			return nil
		}
		return c.directError("peer connection", err, tokenValue)
	}
	if c.peerImplicitDirectReady && c.peerStagedTransport && !c.peerRequiresDirect() {
		return nil
	}
	if err := attempt.sendDirectStatus(c.connection(0), c.Key, directStatusReady); err != nil {
		attempt.closeDirectPending()
		return c.directError("peer readiness", err, tokenValue)
	}
	return nil
}

func (c *Client) finishDirectReceiverFailure(setupErr error, tokenValue string, attempt *transferAttemptState) error {
	directErr := c.directError("peer connection", setupErr, tokenValue)
	var authErr directquic.AuthenticationError
	if errors.As(setupErr, &authErr) {
		return directErr
	}
	if !c.directFallbackAllowed() {
		return directErr
	}
	attempt.cancelDirectSetup()
	reason := directquic.ClassifyPunchFailure(directErr)
	log.Infof("note: direct P2P punch failed (%s), falling back to relay", reason)
	log.Debugf("Direct setup failed; requesting QUIC relay fallback: %v", directErr)
	if err := attempt.sendDirectStatus(c.connection(0), c.Key, directStatusFallback); err != nil {
		return c.directError("relay fallback request", err, tokenValue)
	}
	return nil
}

func (c *Client) processDirectOffer(m message.Message, attempt *transferAttemptState) (err error) {
	defer func() {
		if err != nil {
			attempt.cancelDirectSetup()
		}
	}()
	if c.Options.IsSender {
		return errors.New("sender rejected a Direct offer from the receiver")
	}
	if c.Options.RelayOnly && c.directFallbackAllowed() {
		log.Infof("QUIC --relay-only active; declining direct P2P offer immediately")
		return attempt.sendDirectStatus(c.connection(0), c.Key, directStatusFallback)
	}
	if !c.localDirectSupported() || !c.direct.peerCapable {
		return errors.New("Direct offer received without negotiated Direct mode")
	}
	if c.direct.offerReceived {
		return errors.New("duplicate Direct offer rejected")
	}
	c.direct.offerReceived = true
	tokenValue := m.Message
	if err := c.validateDirectOffer(tokenValue); err != nil {
		return c.directError("offer validation", err, tokenValue)
	}

	setupCtx, cancel, deadline := attempt.beginDirectSetup(c.stop.ctx)
	dialResult := make(chan directDialResult)
	go func() {
		bundle, err := c.dialDirectData(setupCtx, tokenValue)
		result := directDialResult{bundle: bundle, err: err}
		select {
		case dialResult <- result:
		case <-setupCtx.Done():
			if bundle != nil {
				_ = bundle.Close()
			}
		}
	}()
	if c.peerImplicitDirectReady && c.peerStagedTransport && !c.peerRequiresDirect() {
		go func() {
			timer := time.NewTimer(time.Until(deadline))
			defer timer.Stop()
			select {
			case result := <-dialResult:
				if result.err != nil {
					if finishErr := c.finishDirectReceiverFailure(result.err, tokenValue, attempt); finishErr != nil {
						attempt.report(finishErr)
					}
					return
				}
				if finishErr := c.finishDirectReceiverDial(result.bundle, cancel, tokenValue, attempt); finishErr != nil {
					attempt.report(finishErr)
				}
			case <-timer.C:
				cancel()
				if finishErr := c.finishDirectReceiverFailure(context.DeadlineExceeded, tokenValue, attempt); finishErr != nil {
					attempt.report(finishErr)
				}
			case <-c.stop.ctx.Done():
				cancel()
			}
		}()
		return nil
	}
	timer := time.NewTimer(time.Until(deadline))
	select {
	case result := <-dialResult:
		timer.Stop()
		if result.err != nil {
			cancel()
			return c.finishDirectReceiverFailure(result.err, tokenValue, attempt)
		}
		return c.finishDirectReceiverDial(result.bundle, cancel, tokenValue, attempt)
	case <-timer.C:
		cancel()
		return c.finishDirectReceiverFailure(context.DeadlineExceeded, tokenValue, attempt)
	case <-c.stop.ctx.Done():
		timer.Stop()
		cancel()
		return c.directError("peer connection", c.stop.ctx.Err(), tokenValue)
	}
}

func (c *Client) processTransportSelect(m message.Message, attempt *transferAttemptState) error {
	if c.Options.IsSender {
		return errors.New("sender rejected a transport selection from the receiver")
	}
	if !c.direct.peerCapable {
		return errors.New("transport selection received without negotiated Direct support")
	}
	if c.transportSelectionReceived {
		return errors.New("duplicate transport selection rejected")
	}
	c.transportSelectionReceived = true

	switch TransportMode(m.Message) {
	case TransportDirect:
		bundle, cancel := attempt.takeDirectPending()
		if bundle == nil && c.peerImplicitDirectReady {
			select {
			case <-attempt.directPendingReady():
				bundle, cancel = attempt.takeDirectPending()
			case <-time.After(stagedSelectionTimeout):
				return errors.New("Direct selected before receiver connection became ready")
			case <-c.stop.ctx.Done():
				return c.stop.ctx.Err()
			}
		}
		if bundle == nil {
			if cancel != nil {
				cancel()
			}
			return errors.New("Direct selected without a ready connection")
		}
		log.Debug("selected Direct data transport")
		if err := c.installDirectBundle(bundle, cancel, attempt); err != nil {
			return err
		}
		return c.finishDataTransportActivation()
	case TransportRelay:
		if !c.directFallbackAllowed() {
			return errors.New("peer selected relay when Direct fallback is not allowed")
		}
		log.Debug("selected QUIC relay data transport after Direct fallback")
		if c.peerStagedTransport && c.relayStandbyIsReady() {
			return c.commitStagedRelayReceiver(attempt)
		}
		attempt.closeDirectPending()
		attempt.cancelDirectSetup()
		attempt.finishDirectSetup()
		return c.activateRelayDataChannels(attempt)
	default:
		return fmt.Errorf("invalid transport selection %q", m.Message)
	}
}

func (c *Client) processUnexpectedDirectStatus(m message.Message) error {
	if !c.Options.IsSender {
		return errors.New("receiver rejected a Direct status from the sender")
	}
	if c.selectedDataTransport.Load() == selectedTransportRelay &&
		(m.Message == directStatusReady || m.Message == directStatusFallback) {
		log.Debugf("ignoring late Direct status after relay selection: %s", m.Message)
		return nil
	}
	return fmt.Errorf("unexpected Direct status %q", m.Message)
}
