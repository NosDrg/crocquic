package croc

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/schollz/croc/v11/src/directquic"
	"github.com/schollz/croc/v11/src/directtransport"
	log "github.com/schollz/croc/v11/src/logger"
	"github.com/schollz/croc/v11/src/message"
	"github.com/schollz/croc/v11/src/utils"
)

type quicDataTransport struct {
	client   *Client
	config   directquic.Config
	mu       sync.Mutex
	listener *directquic.Listener
}

func newQUICDataTransport(c *Client, ops Options) *quicDataTransport {
	n := ops.QUICStreams
	if ops.NoMultiplexing {
		n = 1
	}
	if n == 0 {
		n = 4
	}
	stun := ops.QUICStun
	if ops.OnlyLocal || ops.RelayOnly {
		stun = ""
	}
	bindIP := ops.QUICBindIP
	if bindIP == "" && ops.Interface != "" {
		if ips, err := utils.GetPrioritizedLocalIPs(ops.Interface); err == nil && len(ips) > 0 {
			bindIP = ips[0]
		}
	}
	return &quicDataTransport{client: c, config: directquic.Config{
		Streams:           n,
		STUN:              stun,
		BindIP:            bindIP,
		Interface:         ops.Interface,
		PunchTimeout:      directquic.DefaultPunchTimeout,
		CongestionControl: ops.CongestionControl,
	}}
}
func (q *quicDataTransport) Available() bool {
	return q.client == nil || !q.client.Options.RelayOnly
}
func (q *quicDataTransport) configWithCandidates() directquic.Config {
	cfg := q.config
	if q.client != nil {
		cands := q.client.gatherDirectCandidates()
		if q.client.Options.DisableLocal {
			var wanOnly []directquic.Candidate
			for _, cand := range cands {
				if cand.Type == directquic.CandidateSrflx {
					wanOnly = append(wanOnly, cand)
				}
			}
			cands = wanOnly
		}
		cfg.ObservedCandidates = cands
	}
	return cfg
}
func (q *quicDataTransport) Listen(ctx context.Context, key []byte, events directtransport.PathEvent) (directDataListener, error) {
	if q.client != nil && q.client.Options.RelayOnly {
		return nil, directquic.PunchError{Reason: directquic.PunchReasonPeerUnsupported, Err: errors.New("direct P2P disabled by --relay-only")}
	}
	l, e := directquic.Listen(ctx, key, q.configWithCandidates())
	if e != nil {
		return nil, e
	}
	q.mu.Lock()
	q.listener = l
	q.mu.Unlock()
	return quicDataListener{l}, nil
}
func (q *quicDataTransport) ValidateOffer(raw string, key []byte) error {
	_, e := directquic.Parse(raw, key)
	return e
}
func (q *quicDataTransport) Dial(ctx context.Context, raw string, key []byte, events directtransport.PathEvent) (*directDataBundle, error) {
	if q.client != nil && q.client.Options.RelayOnly {
		return nil, directquic.PunchError{Reason: directquic.PunchReasonPeerUnsupported, Err: errors.New("direct P2P disabled by --relay-only")}
	}
	b, e := directquic.Dial(ctx, key, raw, q.configWithCandidates(), func(answer string) error {
		return message.Send(q.client.connection(0), key, message.Message{Type: message.TypeQUICAnswer, Message: answer})
	})
	if e != nil {
		return nil, e
	}
	return quicBundle(b), nil
}
func (q *quicDataTransport) answer(raw string) error {
	q.mu.Lock()
	l := q.listener
	q.mu.Unlock()
	if l == nil {
		return directquic.AuthenticationError{Err: errors.New("ICE answer without active listener")}
	}
	return l.Answer(raw)
}

type quicDataListener struct{ *directquic.Listener }

func (l quicDataListener) Accept(ctx context.Context) (*directDataBundle, error) {
	b, e := l.Listener.Accept(ctx)
	if e != nil {
		return nil, e
	}
	return quicBundle(b), nil
}
func quicBundle(b *directquic.Bundle) *directDataBundle {
	log.Infof("QUIC data route=direct streams=%d (file bytes bypass relay)", len(b.Connections))
	return &directDataBundle{connections: b.Connections, cleanup: b.Close, stats: func() directtransport.BundleStats {
		return directtransport.BundleStats{Path: "direct-quic", StreamCount: len(b.Connections)}
	}}
}
func (c *Client) processQUICAnswer(m message.Message) error {
	q, ok := c.dataTransport().(*quicDataTransport)
	if !ok || !c.Options.IsSender || c.Key == nil {
		return fmt.Errorf("unexpected QUIC ICE answer")
	}
	return q.answer(m.Message)
}
