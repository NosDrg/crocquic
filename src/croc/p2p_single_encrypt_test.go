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
	"time"

	"github.com/schollz/croc/v11/src/benchmetrics"
	"github.com/schollz/croc/v11/src/comm"
	"github.com/schollz/croc/v11/src/crypt"
	"github.com/schollz/croc/v11/src/directquic"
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

func TestP2PSingleEncryptDirectQUICChunkedManifestAndWireSavings(t *testing.T) {
	const (
		numStreams = 4
		chunkSize  = models.STREAM_BUFFER_SIZE / 2 // 32 KiB
		chunkCount = 128                           // 4 MiB total
		fileSize   = chunkSize * chunkCount
	)

	srcData := make([]byte, fileSize)
	if _, err := rand.Read(srcData); err != nil {
		t.Fatal(err)
	}
	expectedHash := sha256.Sum256(srcData)

	runDirectQUICTransfer := func(t *testing.T, enableSingleEncrypt bool) (streamTxBytes uint64, senderActive, receiverActive bool) {
		t.Helper()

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

		key := bytes.Repeat([]byte{0x5A}, 32)
		aead, err := crypt.NewAESGCM(key)
		if err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		// Establish a real Pion ICE + 4-stream mutually-pinned directquic session.
		cfg := directquic.Config{
			Streams:         numStreams,
			BindIP:          "127.0.0.1",
			IncludeLoopback: true,
			PunchTimeout:    10 * time.Second,
		}
		ln, err := directquic.Listen(ctx, key, cfg)
		if err != nil {
			t.Fatalf("directquic.Listen failed: %v", err)
		}
		defer ln.Close()

		type acceptRes struct {
			bundle *directquic.Bundle
			err    error
		}
		acceptCh := make(chan acceptRes, 1)
		go func() {
			b, aErr := ln.Accept(ctx)
			acceptCh <- acceptRes{bundle: b, err: aErr}
		}()

		recvBundle, err := directquic.Dial(ctx, key, ln.Offer(), cfg, ln.Answer)
		if err != nil {
			t.Fatalf("directquic.Dial failed: %v", err)
		}
		defer recvBundle.Close()

		acc := <-acceptCh
		if acc.err != nil {
			t.Fatalf("directquic.Accept failed: %v", acc.err)
		}
		sendBundle := acc.bundle
		defer sendBundle.Close()

		if len(sendBundle.Connections) != numStreams || len(recvBundle.Connections) != numStreams {
			t.Fatalf("expected %d directquic streams, got sender=%d receiver=%d",
				numStreams, len(sendBundle.Connections), len(recvBundle.Connections))
		}

		ctrlSendConn, ctrlRecvConn := net.Pipe()
		defer ctrlSendConn.Close()
		defer ctrlRecvConn.Close()
		ctrlSendComm := comm.New(ctrlSendConn)
		ctrlRecvComm := comm.New(ctrlRecvConn)

		// Pre-allocate 16 connection slots just like croc.New() so trailing nil
		// slots in c.conn[5..15] are exercised on the real directquic path.
		sender := &Client{
			Options: Options{
				IsSender:         true,
				UseQUIC:          true,
				OnlyLocal:        true,
				NoCompress:       true,
				P2PSingleEncrypt: enableSingleEncrypt,
				HashAlgorithm:    "xxhash",
				Quiet:            true,
			},
			Key:                 key,
			dataAEAD:            aead,
			conn:                make([]*comm.Comm, 16),
			peerChunkedFileInfo: true,
			mutex:               &sync.Mutex{},
			receiveMutex:        &sync.Mutex{},
			stop:                newStop(ctx),
		}
		sender.setConnection(0, ctrlSendComm)
		sender.selectedDataTransport.Store(selectedTransportDirect)
		sender.replaceDataConnections(sendBundle.Connections)

		receiver := &Client{
			Options: Options{
				IsSender:         false,
				UseQUIC:          true,
				OnlyLocal:        true,
				NoCompress:       true,
				NoPrompt:         true,
				Overwrite:        true,
				P2PSingleEncrypt: enableSingleEncrypt,
				HashAlgorithm:    "xxhash",
				Quiet:            true,
			},
			Key:                    key,
			dataAEAD:               aead,
			conn:                   make([]*comm.Comm, 16),
			peerChunkedFileInfo:    true,
			peerPerFileCompression: true,
			CurrentFile:            fwrite,
			CurrentFileChunkCount:  chunkCount,
			mutex:                  &sync.Mutex{},
			receiveMutex:           &sync.Mutex{},
			stop:                   newStop(ctx),
		}
		receiver.setConnection(0, ctrlRecvComm)
		receiver.selectedDataTransport.Store(selectedTransportDirect)
		receiver.replaceDataConnections(recvBundle.Connections)
		receiver.updateLifecycle(func(s *transferLifecycle) { s.ChannelSecured = true })

		// Exercise the real chunked fileinfo-start / fileinfo-batch / fileinfo-end
		// manifest path over the encrypted control channel.
		senderFeatures := []string{perFileCompressionFeature}
		p2pBinding, offered := sender.senderP2PSingleEncryptOffer()
		if enableSingleEncrypt && (!offered || p2pBinding == "") {
			t.Fatalf("expected senderP2PSingleEncryptOffer to succeed on real directquic, got offered=%v binding=%q", offered, p2pBinding)
		}
		if offered {
			senderFeatures = append(senderFeatures, p2pSingleEncryptFeature)
		}

		manifestInfo := SenderInfo{
			FilesToTransfer: []FileInfo{{
				Name:         "dest.bin",
				FolderRemote: ".",
				Size:         fileSize,
				IsCompressed: false,
			}},
			NoCompress:        true,
			HashAlgorithm:     "xxhash",
			Features:          senderFeatures,
			P2PChannelBinding: p2pBinding,
		}

		sendInfoErr := make(chan error, 1)
		go func() {
			sendInfoErr <- sender.sendSenderInfo(manifestInfo)
		}()

		var sawStart, sawBatch, sawEnd bool
		for !sawEnd {
			raw, rErr := ctrlRecvComm.Receive()
			if rErr != nil {
				t.Fatalf("receive chunked manifest frame: %v", rErr)
			}
			msg, mErr := message.Decode(key, raw)
			if mErr != nil {
				t.Fatalf("decode chunked manifest frame: %v", mErr)
			}
			switch msg.Type {
			case message.TypeFileInfoStart:
				sawStart = true
				if err := receiver.processMessageFileInfoStart(msg); err != nil {
					t.Fatalf("processMessageFileInfoStart: %v", err)
				}
			case message.TypeFileInfoBatch:
				sawBatch = true
				if err := receiver.processMessageFileInfoBatch(msg); err != nil {
					t.Fatalf("processMessageFileInfoBatch: %v", err)
				}
			case message.TypeFileInfoEnd:
				sawEnd = true
				if _, err := receiver.processMessageFileInfoEnd(msg); err != nil {
					t.Fatalf("processMessageFileInfoEnd: %v", err)
				}
			default:
				t.Fatalf("unexpected manifest message type %q", msg.Type)
			}
		}
		if err := <-sendInfoErr; err != nil {
			t.Fatalf("sendSenderInfo failed: %v", err)
		}
		if !sawStart || !sawBatch || !sawEnd {
			t.Fatalf("expected chunked manifest sequence start/batch/end, got start=%v batch=%v end=%v", sawStart, sawBatch, sawEnd)
		}

		recvFeatures, recvBinding := receiver.activateReceiverP2PSingleEncrypt()
		sender.activateSenderP2PSingleEncrypt(RemoteFileRequest{
			Features:          recvFeatures,
			P2PChannelBinding: recvBinding,
		})

		senderActive = sender.p2pSingleEncryptActive.Load()
		receiverActive = receiver.p2pSingleEncryptActive.Load()
		if senderActive != enableSingleEncrypt || receiverActive != enableSingleEncrypt {
			t.Fatalf("p2pSingleEncryptActive mismatch: want=%v, got sender=%v receiver=%v",
				enableSingleEncrypt, senderActive, receiverActive)
		}

		receiver.FilesToTransferCurrentNum = 0
		receiver.CurrentFile = fwrite
		receiver.CurrentFileChunkCount = chunkCount
		receiver.setActiveReceiveFile(fwrite, fileSize, chunkCount)

		queue := newRequestedChunkQueue(nil, fileSize, chunkSize, nil)
		queue.compressed = false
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

		txBefore := benchmetrics.Global.StreamTxBytes.Load()

		var recvWG sync.WaitGroup
		for i := 1; i <= numStreams; i++ {
			recvWG.Add(1)
			go func(idx int) {
				defer recvWG.Done()
				receiver.receiveData(idx-1, receiver.connection(idx), recvAttempt)
			}(i)
		}

		var sendWG sync.WaitGroup
		for i := 1; i <= numStreams; i++ {
			sendWG.Add(1)
			go func(idx int) {
				defer sendWG.Done()
				sender.sendData(idx-1, sender.connection(idx), fread, queue, sendAttempt)
			}(i)
		}

		sendWG.Wait()
		txAfter := benchmetrics.Global.StreamTxBytes.Load()
		streamTxBytes = txAfter - txBefore

		if err := <-closeDone; err != nil {
			t.Fatalf("close-sender error: %v", err)
		}
		for i := 1; i <= numStreams; i++ {
			sender.connection(i).Close()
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
		return streamTxBytes, senderActive, receiverActive
	}

	aesStreamBytes, aesSenderActive, aesRecvActive := runDirectQUICTransfer(t, false)
	if aesSenderActive || aesRecvActive {
		t.Fatalf("expected single-encrypt inactive in AES-GCM baseline, got sender=%v receiver=%v", aesSenderActive, aesRecvActive)
	}

	p2pStreamBytes, p2pSenderActive, p2pRecvActive := runDirectQUICTransfer(t, true)
	if !p2pSenderActive || !p2pRecvActive {
		t.Fatalf("expected single-encrypt active on both peers, got sender=%v receiver=%v", p2pSenderActive, p2pRecvActive)
	}

	if p2pStreamBytes >= aesStreamBytes {
		t.Fatalf("expected p2p-single-encrypt stream_bytes (%d) < AES-GCM stream_bytes (%d)", p2pStreamBytes, aesStreamBytes)
	}
	savedBytes := aesStreamBytes - p2pStreamBytes
	minExpectedSavings := uint64(24 * chunkCount)
	exactExpectedSavings := uint64(28 * chunkCount)
	t.Logf("directquic 4-stream stream_bytes: aes_gcm=%d p2p_single_encrypt=%d saved=%d (expected ~%d for %d chunks)",
		aesStreamBytes, p2pStreamBytes, savedBytes, exactExpectedSavings, chunkCount)
	if savedBytes < minExpectedSavings {
		t.Fatalf("insufficient stream_bytes savings: saved=%d, want at least %d (expected ~%d)",
			savedBytes, minExpectedSavings, exactExpectedSavings)
	}
}
