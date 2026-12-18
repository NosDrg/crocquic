package croc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/schollz/croc/v11/src/benchmetrics"
	"github.com/schollz/croc/v11/src/directquic"
	"github.com/schollz/croc/v11/src/directtransport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRelayOnlyValidationErrors(t *testing.T) {
	t.Run("relay-only-with-local-rejected", func(t *testing.T) {
		_, err := New(Options{
			IsSender:     true,
			SharedSecret: "test-relay-only-local",
			RelayAddress: "127.0.0.1:9009",
			OnlyLocal:    true,
			RelayOnly:    true,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--relay-only")
		assert.Contains(t, err.Error(), "--local")
	})

	t.Run("relay-only-without-relay-rejected", func(t *testing.T) {
		_, err := New(Options{
			IsSender:     true,
			SharedSecret: "test-relay-only-norelay",
			RelayOnly:    true,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--relay")
	})

	t.Run("relay-only-with-transport-direct-rejected", func(t *testing.T) {
		_, err := New(Options{
			IsSender:     true,
			SharedSecret: "test-relay-only-direct",
			RelayAddress: "127.0.0.1:9009",
			RelayOnly:    true,
			Transport:    TransportDirect,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--relay-only")
	})
}

func TestRelayOnlyTransferSkipsDirectAndEnforcesAESGCM(t *testing.T) {
	srcDir := t.TempDir()
	dstDir := t.TempDir()
	t.Chdir(dstDir)

	fileName := "relay-only-payload.bin"
	srcPath := filepath.Join(srcDir, fileName)
	dstPath := filepath.Join(dstDir, fileName)
	payload := make([]byte, 512*1024)
	_, err := rand.Read(payload)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(srcPath, payload, 0o600))

	relay := startTestRelay(t, 4)
	secret := fmt.Sprintf("relay-only-aes-%d", time.Now().UnixNano())

	benchmetrics.Reset("test", 4)

	sender, err := New(Options{
		IsSender:         true,
		SharedSecret:     secret,
		RelayAddress:     relay.address,
		RelayPassword:    "pass123",
		RelayOnly:        true,
		P2PSingleEncrypt: true, // Security invariant: AES-GCM must stay enabled!
		NoPrompt:         true,
		Curve:            "siec",
		Overwrite:        true,
		NoCompress:       true,
	})
	require.NoError(t, err)

	receiver, err := New(Options{
		IsSender:         false,
		SharedSecret:     secret,
		RelayAddress:     relay.address,
		RelayPassword:    "pass123",
		RelayOnly:        true,
		P2PSingleEncrypt: true, // Security invariant: AES-GCM must stay enabled!
		NoPrompt:         true,
		Curve:            "siec",
		Overwrite:        true,
		NoCompress:       true,
	})
	require.NoError(t, err)

	// Verify direct paths are short-circuited before transfer starts.
	assert.True(t, sender.Options.DisableLocal)
	assert.True(t, receiver.Options.DisableLocal)
	assert.False(t, sender.localDirectSupported())
	assert.False(t, receiver.localDirectSupported())
	assert.False(t, sender.dataTransport().Available())
	assert.False(t, receiver.dataTransport().Available())
	assert.Nil(t, sender.gatherDirectCandidates())
	assert.Nil(t, receiver.gatherDirectCandidates())

	filesInfo, emptyFolders, totalNumberFolders, err := GetFilesInfo([]string{srcPath}, false, false, nil)
	require.NoError(t, err)

	errc := make(chan error, 2)
	go func() {
		errc <- sender.Send(filesInfo, emptyFolders, totalNumberFolders)
	}()
	go func() {
		if err := waitHashed(sender); err != nil {
			errc <- err
			return
		}
		errc <- receiver.Receive()
	}()

	for range 2 {
		select {
		case err := <-errc:
			require.NoError(t, err)
		case <-time.After(20 * time.Second):
			t.Fatal("relay-only transfer timed out")
		}
	}

	assert.Equal(t, int32(selectedTransportRelay), sender.selectedDataTransport.Load())
	assert.Equal(t, int32(selectedTransportRelay), receiver.selectedDataTransport.Load())
	senderRoute, _ := sender.transferRouteSummary()
	receiverRoute, _ := receiver.transferRouteSummary()
	assert.Equal(t, "relay", senderRoute)
	assert.Equal(t, "relay", receiverRoute)
	assert.Equal(t, "relay", benchmetrics.Global.Mode)

	// Security invariant: --p2p-single-encrypt MUST NOT activate on --relay-only.
	assert.False(t, sender.p2pSingleEncryptActive.Load(), "AES-GCM must remain active on --relay-only sender")
	assert.False(t, receiver.p2pSingleEncryptActive.Load(), "AES-GCM must remain active on --relay-only receiver")

	got, err := os.ReadFile(dstPath)
	require.NoError(t, err)
	assert.Equal(t, sha256.Sum256(payload), sha256.Sum256(got))
	assert.True(t, bytes.Equal(payload, got))
}

func TestRelayOnlyAsymmetricPeerImmediateFallback(t *testing.T) {
	cases := []struct {
		name              string
		senderRelayOnly   bool
		receiverRelayOnly bool
	}{
		{name: "sender-relay-only", senderRelayOnly: true, receiverRelayOnly: false},
		{name: "receiver-relay-only", senderRelayOnly: false, receiverRelayOnly: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srcDir := t.TempDir()
			dstDir := t.TempDir()
			t.Chdir(dstDir)

			fileName := tc.name + ".bin"
			srcPath := filepath.Join(srcDir, fileName)
			dstPath := filepath.Join(dstDir, fileName)
			payload := make([]byte, 256*1024)
			_, err := rand.Read(payload)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(srcPath, payload, 0o600))

			relay := startTestRelay(t, 4)
			secret := fmt.Sprintf("relay-only-asym-%s-%d", tc.name, time.Now().UnixNano())

			sender, err := New(Options{
				IsSender:      true,
				SharedSecret:  secret,
				RelayAddress:  relay.address,
				RelayPassword: "pass123",
				RelayOnly:     tc.senderRelayOnly,
				DisableLocal:  true,
				NoPrompt:      true,
				Curve:         "siec",
				Overwrite:     true,
				NoCompress:    true,
			})
			require.NoError(t, err)

			receiver, err := New(Options{
				IsSender:      false,
				SharedSecret:  secret,
				RelayAddress:  relay.address,
				RelayPassword: "pass123",
				RelayOnly:     tc.receiverRelayOnly,
				DisableLocal:  true,
				NoPrompt:      true,
				Curve:         "siec",
				Overwrite:     true,
				NoCompress:    true,
			})
			require.NoError(t, err)

			filesInfo, emptyFolders, totalNumberFolders, err := GetFilesInfo([]string{srcPath}, false, false, nil)
			require.NoError(t, err)

			start := time.Now()
			errc := make(chan error, 2)
			go func() {
				errc <- sender.Send(filesInfo, emptyFolders, totalNumberFolders)
			}()
			go func() {
				if err := waitHashed(sender); err != nil {
					errc <- err
					return
				}
				errc <- receiver.Receive()
			}()

			for range 2 {
				select {
				case err := <-errc:
					require.NoError(t, err)
				case <-time.After(15 * time.Second):
					t.Fatalf("%s transfer timed out", tc.name)
				}
			}
			elapsed := time.Since(start)

			assert.Less(t, elapsed, directquic.DefaultPunchTimeout,
				"asymmetric --relay-only should switch straight to relay without waiting for PunchTimeout")
			assert.Equal(t, int32(selectedTransportRelay), sender.selectedDataTransport.Load())
			assert.Equal(t, int32(selectedTransportRelay), receiver.selectedDataTransport.Load())

			got, err := os.ReadFile(dstPath)
			require.NoError(t, err)
			assert.Equal(t, sha256.Sum256(payload), sha256.Sum256(got))
		})
	}
}

// emptyCandidatesDirectTransport simulates a direct listener whose offer fails
// fast with PunchError(unreachable) due to zero viable candidates, exercising
// the full direct-to-relay fallback path in croc without waiting for PunchTimeout.
type emptyCandidatesDirectTransport struct {
	punchTimeout time.Duration
}

type failFastDirectListener struct {
	offer string
}

func (l *failFastDirectListener) Offer() string { return l.offer }
func (l *failFastDirectListener) Accept(ctx context.Context) (*directDataBundle, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (l *failFastDirectListener) Close() error { return nil }

func (t *emptyCandidatesDirectTransport) Available() bool { return true }
func (t *emptyCandidatesDirectTransport) ValidateOffer(offer string, _ []byte) error {
	if offer == "" {
		return errors.New("empty offer")
	}
	return nil
}
func (t *emptyCandidatesDirectTransport) Listen(_ context.Context, _ []byte, _ directtransport.PathEvent) (directDataListener, error) {
	return &failFastDirectListener{offer: "no-viable-candidates"}, nil
}
func (t *emptyCandidatesDirectTransport) Dial(_ context.Context, _ string, _ []byte, _ directtransport.PathEvent) (*directDataBundle, error) {
	return nil, directquic.PunchError{
		Reason: directquic.PunchReasonUnreachable,
		Err:    errors.New("remote peer advertised no viable direct UDP candidates"),
	}
}

func TestDirectFallbackEmptyCandidatesFailFast(t *testing.T) {
	srcDir := t.TempDir()
	dstDir := t.TempDir()
	t.Chdir(dstDir)

	fileName := "failfast-fallback.bin"
	srcPath := filepath.Join(srcDir, fileName)
	dstPath := filepath.Join(dstDir, fileName)
	payload := make([]byte, 256*1024)
	_, err := rand.Read(payload)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(srcPath, payload, 0o600))

	relay := startTestRelay(t, 4)
	secret := fmt.Sprintf("failfast-fallback-%d", time.Now().UnixNano())

	dt := &emptyCandidatesDirectTransport{punchTimeout: directquic.DefaultPunchTimeout}

	sender, err := newClient(Options{
		UseQUIC:       true,
		QUICStreams:   4,
		IsSender:      true,
		SharedSecret:  secret,
		RelayAddress:  relay.address,
		RelayPassword: "pass123",
		DisableLocal:  true,
		NoPrompt:      true,
		Curve:         "siec",
		Overwrite:     true,
		NoCompress:    true,
		Transport:     TransportAuto,
	}, dt)
	require.NoError(t, err)

	receiver, err := newClient(Options{
		UseQUIC:       true,
		QUICStreams:   4,
		IsSender:      false,
		SharedSecret:  secret,
		RelayAddress:  relay.address,
		RelayPassword: "pass123",
		DisableLocal:  true,
		NoPrompt:      true,
		Curve:         "siec",
		Overwrite:     true,
		NoCompress:    true,
		Transport:     TransportAuto,
	}, dt)
	require.NoError(t, err)

	filesInfo, emptyFolders, totalNumberFolders, err := GetFilesInfo([]string{srcPath}, false, false, nil)
	require.NoError(t, err)

	start := time.Now()
	errc := make(chan error, 2)
	go func() {
		errc <- sender.Send(filesInfo, emptyFolders, totalNumberFolders)
	}()
	go func() {
		if err := waitHashed(sender); err != nil {
			errc <- err
			return
		}
		errc <- receiver.Receive()
	}()

	for range 2 {
		select {
		case err := <-errc:
			require.NoError(t, err)
		case <-time.After(15 * time.Second):
			t.Fatal("fail-fast direct-to-relay fallback timed out")
		}
	}
	elapsed := time.Since(start)

	assert.Less(t, elapsed, time.Second,
		"fail-fast fallback on empty candidates must complete well under 1s (not waiting out DefaultPunchTimeout)")
	assert.Equal(t, int32(selectedTransportRelay), sender.selectedDataTransport.Load())
	assert.Equal(t, int32(selectedTransportRelay), receiver.selectedDataTransport.Load())

	got, err := os.ReadFile(dstPath)
	require.NoError(t, err)
	assert.Equal(t, sha256.Sum256(payload), sha256.Sum256(got))
}

func TestCongestionControlOptionValidationAndPlumbing(t *testing.T) {
	_, err := New(Options{
		IsSender:          true,
		SharedSecret:      "cc-invalid-test",
		OnlyLocal:         true,
		CongestionControl: "bogus",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid congestion control")

	c, err := New(Options{
		IsSender:          true,
		SharedSecret:      "cc-bbr-test",
		OnlyLocal:         true,
		CongestionControl: "BBR",
	})
	require.NoError(t, err)
	assert.Equal(t, "bbr", c.Options.CongestionControl)
	qt, ok := c.dataTransport().(*quicDataTransport)
	require.True(t, ok)
	assert.Equal(t, "bbr", qt.config.CongestionControl)
}
