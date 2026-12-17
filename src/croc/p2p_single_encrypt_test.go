package croc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/schollz/croc/v11/src/comm"
	"github.com/schollz/croc/v11/src/crypt"
	"github.com/schollz/croc/v11/src/message"
	"github.com/schollz/croc/v11/src/models"
)

// boundPipeConn wraps net.Conn with a deterministic TLS 1.3 channel binding
// to simulate direct QUIC connections (matching EKM) or a MITM/relay (different EKM).
type boundPipeConn struct {
	net.Conn
	ekm []byte
}

func (b *boundPipeConn) TLSChannelBinding() ([]byte, error) {
	return append([]byte(nil), b.ekm...), nil
}

func newBoundPipePair(senderEKM, receiverEKM []byte) (net.Conn, net.Conn) {
	sConn, rConn := net.Pipe()
	return &boundPipeConn{Conn: sConn, ekm: senderEKM}, &boundPipeConn{Conn: rConn, ekm: receiverEKM}
}

func TestP2PSingleEncryptDirectFourStreamIntegrity(t *testing.T) {
	for _, compressed := range []bool{false, true} {
		name := "uncompressed"
		if compressed {
			name = "compressed"
		}
		t.Run(name, func(t *testing.T) {
			const (
				numStreams = 4
				chunkSize  = models.STREAM_BUFFER_SIZE / 2
				fileSize   = 2*1024*1024 + 137
			)

			srcData := make([]byte, fileSize)
			if compressed {
				pattern := bytes.Repeat([]byte("crocquic-p2p-single-encrypt-data"), 128)
				for off := 0; off < len(srcData); off += len(pattern) {
					copy(srcData[off:], pattern)
				}
				if _, err := rand.Read(srcData[:4096]); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := rand.Read(srcData); err != nil {
					t.Fatal(err)
				}
			}
			expectedHash := sha256.Sum256(srcData)

			tmpDir := t.TempDir()
			srcPath := filepath.Join(tmpDir, "source.bin")
			dstPath := filepath.Join(tmpDir, "dest.bin")
			if err := os.WriteFile(srcPath, srcData, 0o600); err != nil {
				t.Fatal(err)
			}
			fread, err := os.Open(srcPath)
			if err != nil {
				t.Fatal(err)
			}
			defer fread.Close()

			fwrite, err := os.OpenFile(dstPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			defer fwrite.Close()

			key := bytes.Repeat([]byte{0x77}, 32)
			aead, err := crypt.NewAESGCM(key)
			if err != nil {
				t.Fatal(err)
			}

			ctrlSendConn, ctrlRecvConn := net.Pipe()
			defer ctrlSendConn.Close()
			defer ctrlRecvConn.Close()
			ctrlSendComm := comm.New(ctrlSendConn)
			ctrlRecvComm := comm.New(ctrlRecvConn)

			sharedEKM := bytes.Repeat([]byte{0xA5}, 32)
			sendConns := make([]*comm.Comm, numStreams+1)
			recvConns := make([]*comm.Comm, numStreams+1)
			sendConns[0] = ctrlSendComm
			recvConns[0] = ctrlRecvComm
			for i := 1; i <= numStreams; i++ {
				sConn, rConn := newBoundPipePair(sharedEKM, sharedEKM)
				sendConns[i] = comm.New(sConn)
				recvConns[i] = comm.New(rConn)
			}
			defer func() {
				for i := 1; i <= numStreams; i++ {
					sendConns[i].Close()
					recvConns[i].Close()
				}
			}()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			sender := &Client{
				Options:      Options{IsSender: true, P2PSingleEncrypt: true},
				Key:          key,
				dataAEAD:     aead,
				conn:         sendConns,
				mutex:        &sync.Mutex{},
				receiveMutex: &sync.Mutex{},
				stop:         newStop(ctx),
			}
			sender.selectedDataTransport.Store(selectedTransportDirect)

			chunkCount := (fileSize + chunkSize - 1) / chunkSize
			receiver := &Client{
				Options:                   Options{IsSender: false, P2PSingleEncrypt: true},
				Key:                       key,
				dataAEAD:                  aead,
				conn:                      recvConns,
				FilesToTransfer:           []FileInfo{{Name: "dest.bin", Size: fileSize, IsCompressed: compressed}},
				FilesToTransferCurrentNum: 0,
				CurrentFile:               fwrite,
				CurrentFileChunkCount:     chunkCount,
				peerPerFileCompression:    true,
				mutex:                     &sync.Mutex{},
				receiveMutex:              &sync.Mutex{},
				stop:                      newStop(ctx),
			}
			receiver.selectedDataTransport.Store(selectedTransportDirect)
			receiver.setActiveReceiveFile(fwrite, fileSize, chunkCount)

			// Execute channel-bound negotiation between sender and receiver.
			offerMAC, ok := sender.senderP2PSingleEncryptOffer()
			if !ok || offerMAC == "" {
				t.Fatal("expected sender to offer channel-bound P2P single-encrypt")
			}
			receiver.evaluateSenderP2PSingleEncryptOffer(SenderInfo{
				Features:          []string{perFileCompressionFeature, p2pSingleEncryptFeature},
				P2PChannelBinding: offerMAC,
			})
			recvFeatures, recvMAC := receiver.activateReceiverP2PSingleEncrypt()
			if !receiver.p2pSingleEncryptActive.Load() {
				t.Fatal("expected receiver to activate P2P single-encrypt")
			}
			sender.activateSenderP2PSingleEncrypt(RemoteFileRequest{
				Features:          recvFeatures,
				P2PChannelBinding: recvMAC,
			})
			if !sender.p2pSingleEncryptActive.Load() {
				t.Fatal("expected sender to activate P2P single-encrypt")
			}

			queue := newRequestedChunkQueue(nil, fileSize, chunkSize, nil)
			queue.compressed = compressed
			sendAttempt := &transferAttemptState{ctx: ctx, errc: make(chan error, numStreams)}
			recvAttempt := &transferAttemptState{ctx: ctx, errc: make(chan error, numStreams)}

			closeDone := make(chan error, 1)
			go func() {
				raw, rErr := ctrlSendComm.Receive()
				if rErr != nil {
					closeDone <- rErr
					return
				}
				msg, mErr := message.Decode(key, raw)
				if mErr != nil {
					closeDone <- mErr
					return
				}
				if msg.Type != message.TypeCloseSender {
					closeDone <- io.ErrUnexpectedEOF
					return
				}
				closeDone <- nil
			}()

			var recvWG sync.WaitGroup
			for i := 1; i <= numStreams; i++ {
				recvWG.Add(1)
				go func(idx int) {
					defer recvWG.Done()
					receiver.receiveData(idx-1, recvConns[idx], recvAttempt)
				}(i)
			}

			var sendWG sync.WaitGroup
			for i := 1; i <= numStreams; i++ {
				sendWG.Add(1)
				go func(idx int) {
					defer sendWG.Done()
					sender.sendData(idx-1, sendConns[idx], fread, queue, sendAttempt)
				}(i)
			}

			sendWG.Wait()
			if err := <-closeDone; err != nil {
				t.Fatalf("close-sender error: %v", err)
			}
			for i := 1; i <= numStreams; i++ {
				sendConns[i].Close()
			}
			recvWG.Wait()

			gotData, err := os.ReadFile(dstPath)
			if err != nil {
				t.Fatal(err)
			}
			if gotHash := sha256.Sum256(gotData); gotHash != expectedHash {
				t.Fatalf("SHA-256 mismatch: got %x, want %x", gotHash, expectedHash)
			}
			if !bytes.Equal(gotData, srcData) {
				t.Fatal("byte-for-byte mismatch")
			}
		})
	}
}

func TestP2PSingleEncryptRelayStrictlyKeepsAESGCM(t *testing.T) {
	key := bytes.Repeat([]byte{0x33}, 32)
	aead, err := crypt.NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}

	ekm := bytes.Repeat([]byte{0x99}, 32)
	sConn, rConn := newBoundPipePair(ekm, ekm)
	defer sConn.Close()
	defer rConn.Close()
	sComm := comm.New(sConn)
	rComm := comm.New(rConn)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sender := &Client{
		Options:      Options{IsSender: true, P2PSingleEncrypt: true},
		Key:          key,
		dataAEAD:     aead,
		conn:         []*comm.Comm{nil, sComm},
		mutex:        &sync.Mutex{},
		receiveMutex: &sync.Mutex{},
		stop:         newStop(ctx),
	}
	sender.selectedDataTransport.Store(selectedTransportRelay)
	sender.setRelayControlRoute("relay.example.com:9009", "cap", false)

	receiver := &Client{
		Options:      Options{IsSender: false, P2PSingleEncrypt: true},
		Key:          key,
		dataAEAD:     aead,
		conn:         []*comm.Comm{nil, rComm},
		mutex:        &sync.Mutex{},
		receiveMutex: &sync.Mutex{},
		stop:         newStop(ctx),
	}
	receiver.selectedDataTransport.Store(selectedTransportRelay)
	receiver.setRelayControlRoute("relay.example.com:9009", "cap", false)

	// Relay mode must NEVER offer or activate single-encryption.
	if mac, ok := sender.senderP2PSingleEncryptOffer(); ok || mac != "" {
		t.Fatalf("relay mode unexpectedly offered single-encrypt: mac=%q", mac)
	}
	receiver.evaluateSenderP2PSingleEncryptOffer(SenderInfo{
		Features:          []string{p2pSingleEncryptFeature},
		P2PChannelBinding: "forged-mac",
	})
	recvFeatures, recvMAC := receiver.activateReceiverP2PSingleEncrypt()
	if receiver.p2pSingleEncryptActive.Load() || recvMAC != "" || supportsFeature(recvFeatures, p2pSingleEncryptFeature) {
		t.Fatal("relay receiver activated single-encrypt")
	}
	sender.activateSenderP2PSingleEncrypt(RemoteFileRequest{
		Features:          []string{p2pSingleEncryptFeature},
		P2PChannelBinding: "forged-mac",
	})
	if sender.p2pSingleEncryptActive.Load() {
		t.Fatal("relay sender activated single-encrypt")
	}

	// Verify wire payload sent by sendData is encrypted ciphertext (not plaintext).
	secretMarker := []byte("SUPER-SECRET-RELAY-PLAINTEXT-PAYLOAD")
	tmpPath := filepath.Join(t.TempDir(), "secret.bin")
	if err := os.WriteFile(tmpPath, secretMarker, 0o600); err != nil {
		t.Fatal(err)
	}
	fread, err := os.Open(tmpPath)
	if err != nil {
		t.Fatal(err)
	}
	defer fread.Close()

	queue := newRequestedChunkQueue(nil, int64(len(secretMarker)), models.STREAM_BUFFER_SIZE/2, nil)
	attempt := &transferAttemptState{ctx: ctx, errc: make(chan error, 1)}

	wireCh := make(chan []byte, 1)
	go func() {
		wireFrame, _ := rComm.Receive()
		wireCh <- wireFrame
	}()
	sender.sendData(0, sComm, fread, queue, attempt)
	wireBytes := <-wireCh

	if bytes.Contains(wireBytes, secretMarker) {
		t.Fatal("plaintext leaked onto relay wire when P2PSingleEncrypt was set")
	}
	decrypted, err := crypt.DecryptAEADInPlace(wireBytes, aead)
	if err != nil {
		t.Fatalf("expected valid AES-GCM ciphertext on relay wire, got err: %v", err)
	}
	if !bytes.Equal(decrypted[8:], secretMarker) {
		t.Fatalf("decrypted payload mismatch: got %q, want %q", decrypted[8:], secretMarker)
	}
}

func TestP2PSingleEncryptRejectsMITMChannelBindingMismatch(t *testing.T) {
	key := bytes.Repeat([]byte{0x44}, 32)
	senderEKM := bytes.Repeat([]byte{0x11}, 32)
	receiverEKM := bytes.Repeat([]byte{0x22}, 32) // MITM terminates separate TLS sessions

	sConn, rConn := newBoundPipePair(senderEKM, receiverEKM)
	defer sConn.Close()
	defer rConn.Close()

	sender := &Client{
		Options: Options{IsSender: true, P2PSingleEncrypt: true},
		Key:     key,
		conn:    []*comm.Comm{nil, comm.New(sConn)},
	}
	sender.selectedDataTransport.Store(selectedTransportDirect)

	receiver := &Client{
		Options: Options{IsSender: false, P2PSingleEncrypt: true},
		Key:     key,
		conn:    []*comm.Comm{nil, comm.New(rConn)},
	}
	receiver.selectedDataTransport.Store(selectedTransportDirect)

	offerMAC, ok := sender.senderP2PSingleEncryptOffer()
	if !ok {
		t.Fatal("expected sender to compute local binding MAC")
	}
	receiver.evaluateSenderP2PSingleEncryptOffer(SenderInfo{
		Features:          []string{p2pSingleEncryptFeature},
		P2PChannelBinding: offerMAC,
	})
	recvFeatures, recvMAC := receiver.activateReceiverP2PSingleEncrypt()
	if receiver.p2pSingleEncryptActive.Load() || recvMAC != "" || supportsFeature(recvFeatures, p2pSingleEncryptFeature) {
		t.Fatal("MITM channel binding mismatch was not rejected by receiver")
	}
	sender.activateSenderP2PSingleEncrypt(RemoteFileRequest{
		Features:          recvFeatures,
		P2PChannelBinding: recvMAC,
	})
	if sender.p2pSingleEncryptActive.Load() {
		t.Fatal("sender activated single-encrypt despite receiver rejection")
	}
}

func TestP2PSingleEncryptOlderPeerFallback(t *testing.T) {
	key := bytes.Repeat([]byte{0x66}, 32)
	sharedEKM := bytes.Repeat([]byte{0xAB}, 32)

	t.Run("older-receiver-without-feature", func(t *testing.T) {
		sConn, rConn := newBoundPipePair(sharedEKM, sharedEKM)
		defer sConn.Close()
		defer rConn.Close()

		sender := &Client{
			Options: Options{IsSender: true, P2PSingleEncrypt: true},
			Key:     key,
			conn:    []*comm.Comm{nil, comm.New(sConn)},
		}
		sender.selectedDataTransport.Store(selectedTransportDirect)

		// Older receiver sends RemoteFileRequest without p2pSingleEncryptFeature.
		sender.activateSenderP2PSingleEncrypt(RemoteFileRequest{
			Features: []string{perFileCompressionFeature},
		})
		if sender.p2pSingleEncryptActive.Load() {
			t.Fatal("sender activated single-encrypt with non-supporting receiver")
		}
	})

	t.Run("older-sender-without-feature", func(t *testing.T) {
		sConn, rConn := newBoundPipePair(sharedEKM, sharedEKM)
		defer sConn.Close()
		defer rConn.Close()

		receiver := &Client{
			Options: Options{IsSender: false, P2PSingleEncrypt: true},
			Key:     key,
			conn:    []*comm.Comm{nil, comm.New(rConn)},
		}
		receiver.selectedDataTransport.Store(selectedTransportDirect)

		// Older sender sends SenderInfo without p2pSingleEncryptFeature.
		receiver.evaluateSenderP2PSingleEncryptOffer(SenderInfo{
			Features: []string{perFileCompressionFeature},
		})
		recvFeatures, recvMAC := receiver.activateReceiverP2PSingleEncrypt()
		if receiver.p2pSingleEncryptActive.Load() || recvMAC != "" || supportsFeature(recvFeatures, p2pSingleEncryptFeature) {
			t.Fatal("receiver activated single-encrypt with non-supporting sender")
		}
	})
}
