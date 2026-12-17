package croc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/schollz/croc/v11/src/comm"
	"github.com/schollz/croc/v11/src/compress"
	"github.com/schollz/croc/v11/src/crypt"
	"github.com/schollz/croc/v11/src/message"
	"github.com/schollz/croc/v11/src/models"
)

func TestChunkBufferPoolReuseAndOversizeGuard(t *testing.T) {
	// Acquire, write, release, and reacquire to verify length reset and reuse.
	bufPtr := getChunkBuffer(128)
	if len(*bufPtr) != 128 {
		t.Fatalf("expected len 128, got %d", len(*bufPtr))
	}
	if cap(*bufPtr) < defaultChunkBufCap {
		t.Fatalf("expected cap >= %d, got %d", defaultChunkBufCap, cap(*bufPtr))
	}
	putChunkBuffer(bufPtr)

	bufPtr2 := getChunkBuffer(0)
	if len(*bufPtr2) != 0 {
		t.Fatalf("expected len 0, got %d", len(*bufPtr2))
	}
	if cap(*bufPtr2) < defaultChunkBufCap {
		t.Fatalf("expected cap >= %d, got %d", defaultChunkBufCap, cap(*bufPtr2))
	}
	putChunkBuffer(bufPtr2)

	// Oversized request must succeed without polluting the pool.
	oversized := maxPooledChunkBufCap + 4096
	bigPtr := getChunkBuffer(oversized)
	if len(*bigPtr) != oversized {
		t.Fatalf("expected len %d, got %d", oversized, len(*bigPtr))
	}
	putChunkBuffer(bigPtr)

	// Subsequent get should not return the oversized slice.
	nextPtr := getChunkBuffer(64)
	defer putChunkBuffer(nextPtr)
	if cap(*nextPtr) > maxPooledChunkBufCap {
		t.Fatalf("oversized buffer leaked into pool: cap=%d > max=%d", cap(*nextPtr), maxPooledChunkBufCap)
	}
}

func TestConcurrentFourStreamPooledTransferIntegrity(t *testing.T) {
	for _, compressed := range []bool{false, true} {
		name := "uncompressed"
		if compressed {
			name = "compressed"
		}
		t.Run(name, func(t *testing.T) {
			const (
				numStreams = 4
				chunkSize  = models.STREAM_BUFFER_SIZE / 2
				fileSize   = 2*1024*1024 + 137 // 2 MiB + uneven tail across 65 chunks
			)

			// Build deterministic mixed payload (compressible + random) to test both modes.
			srcData := make([]byte, fileSize)
			if compressed {
				pattern := bytes.Repeat([]byte("crocquic-pooled-buffer-transfer-"), 128)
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

			key := bytes.Repeat([]byte{0x42}, 32)
			aead, err := crypt.NewAESGCM(key)
			if err != nil {
				t.Fatal(err)
			}

			// Control pipe for TypeCloseSender notification from receiveData.
			ctrlSendConn, ctrlRecvConn := net.Pipe()
			defer ctrlSendConn.Close()
			defer ctrlRecvConn.Close()
			ctrlSendComm := comm.New(ctrlSendConn)
			ctrlRecvComm := comm.New(ctrlRecvConn)

			// 4 concurrent data pipes mirroring --transfers 4.
			sendComms := make([]*comm.Comm, numStreams)
			recvComms := make([]*comm.Comm, numStreams)
			for i := range numStreams {
				sConn, rConn := net.Pipe()
				sendComms[i] = comm.New(sConn)
				recvComms[i] = comm.New(rConn)
			}
			defer func() {
				for i := range numStreams {
					sendComms[i].Close()
					recvComms[i].Close()
				}
			}()

			chunkCount := (fileSize + chunkSize - 1) / chunkSize
			queue := newRequestedChunkQueue(nil, fileSize, chunkSize, nil)
			queue.compressed = compressed

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			sender := &Client{
				Key:          key,
				dataAEAD:     aead,
				mutex:        &sync.Mutex{},
				receiveMutex: &sync.Mutex{},
				stop:         newStop(ctx),
			}

			receiver := &Client{
				Key:                       key,
				dataAEAD:                  aead,
				conn:                      []*comm.Comm{ctrlRecvComm},
				FilesToTransfer:           []FileInfo{{Name: "dest.bin", Size: fileSize, IsCompressed: compressed}},
				FilesToTransferCurrentNum: 0,
				CurrentFile:               fwrite,
				CurrentFileChunkCount:     chunkCount,
				peerPerFileCompression:    true,
				mutex:                     &sync.Mutex{},
				receiveMutex:              &sync.Mutex{},
				stop:                      newStop(ctx),
			}

			sendAttempt := &transferAttemptState{ctx: ctx, errc: make(chan error, numStreams)}
			recvAttempt := &transferAttemptState{ctx: ctx, errc: make(chan error, numStreams)}

			// Drain control channel for TypeCloseSender.
			closeDone := make(chan error, 1)
			go func() {
				raw, recvErr := ctrlSendComm.Receive()
				if recvErr != nil {
					closeDone <- recvErr
					return
				}
				msg, msgErr := message.Decode(key, raw)
				if msgErr != nil {
					closeDone <- msgErr
					return
				}
				if msg.Type != message.TypeCloseSender {
					closeDone <- io.ErrUnexpectedEOF
					return
				}
				closeDone <- nil
			}()

			var recvWG sync.WaitGroup
			for i := range numStreams {
				recvWG.Add(1)
				go func(idx int) {
					defer recvWG.Done()
					receiver.receiveData(idx, recvComms[idx], recvAttempt)
				}(i)
			}

			var sendWG sync.WaitGroup
			for i := range numStreams {
				sendWG.Add(1)
				go func(idx int) {
					defer sendWG.Done()
					sender.sendData(idx, sendComms[idx], fread, queue, sendAttempt)
				}(i)
			}

			sendWG.Wait()
			if err := <-closeDone; err != nil {
				t.Fatalf("waiting for close-sender: %v", err)
			}
			// Close sender pipes so receiveData loops exit cleanly.
			for i := range numStreams {
				sendComms[i].Close()
			}
			recvWG.Wait()

			select {
			case err := <-sendAttempt.errc:
				t.Fatalf("sender error: %v", err)
			default:
			}
			select {
			case err := <-recvAttempt.errc:
				if _, isDisconnect := err.(transferDisconnectError); !isDisconnect {
					t.Fatalf("receiver error: %v", err)
				}
			default:
			}

			gotData, err := os.ReadFile(dstPath)
			if err != nil {
				t.Fatal(err)
			}
			if len(gotData) != len(srcData) {
				t.Fatalf("size mismatch: got %d, want %d", len(gotData), len(srcData))
			}
			gotHash := sha256.Sum256(gotData)
			if gotHash != expectedHash {
				t.Fatalf("SHA-256 mismatch: got %x, want %x", gotHash, expectedHash)
			}
			if !bytes.Equal(gotData, srcData) {
				t.Fatalf("byte-for-byte mismatch")
			}
		})
	}
}

// BenchmarkChunkTransferHotPath measures allocations per 32 KiB chunk across
// framing, AES-GCM encryption/decryption, and optional compression comparing
// unpooled per-chunk allocations against the pooled hot path.
func BenchmarkChunkTransferHotPath(b *testing.B) {
	const chunkSize = models.STREAM_BUFFER_SIZE / 2
	plainChunk := bytes.Repeat([]byte("crocquic-hotpath-chunk-data-0123"), chunkSize/32)
	key := bytes.Repeat([]byte{0x24}, 32)
	aead, err := crypt.NewAESGCM(key)
	if err != nil {
		b.Fatal(err)
	}

	runBench := func(b *testing.B, pooled bool, compressed bool) {
		sConn, rConn := net.Pipe()
		defer sConn.Close()
		defer rConn.Close()
		sComm := comm.New(sConn)
		rComm := comm.New(rConn)

		b.ReportAllocs()
		b.SetBytes(int64(chunkSize))

		recvErrCh := make(chan error, 1)
		go func() {
			var receivePtr, decompPtr *[]byte
			var receiveBuf, decompBuf []byte
			if pooled {
				receivePtr = getChunkBuffer(0)
				receiveBuf = *receivePtr
				defer func() {
					*receivePtr = receiveBuf
					putChunkBuffer(receivePtr)
				}()
				decompPtr = getChunkBuffer(0)
				decompBuf = *decompPtr
				defer func() {
					*decompPtr = decompBuf
					putChunkBuffer(decompPtr)
				}()
			}
			for range b.N {
				var data []byte
				var rErr error
				if pooled {
					data, rErr = rComm.ReceiveInto(receiveBuf)
					receiveBuf = data
				} else {
					data, rErr = rComm.Receive()
				}
				if rErr != nil {
					recvErrCh <- rErr
					return
				}
				if pooled {
					data, rErr = crypt.DecryptAEADInPlace(data, aead)
				} else {
					data, rErr = crypt.DecryptAEAD(data, aead)
				}
				if rErr != nil {
					recvErrCh <- rErr
					return
				}
				if compressed {
					if pooled {
						data, rErr = compress.DecompressTo(decompBuf, data, maxDecompressedChunkSize)
						decompBuf = data
					} else {
						data, rErr = compress.Decompress(data, maxDecompressedChunkSize)
					}
					if rErr != nil {
						recvErrCh <- rErr
						return
					}
				}
				if len(data) != 8+chunkSize {
					recvErrCh <- io.ErrShortBuffer
					return
				}
			}
			recvErrCh <- nil
		}()

		var payloadPtr, encPtr, compPtr *[]byte
		var payload, encBuf, compBuf []byte
		if pooled {
			payloadPtr = getChunkBuffer(8 + chunkSize)
			payload = *payloadPtr
			defer putChunkBuffer(payloadPtr)
			encPtr = getChunkBuffer(0)
			encBuf = *encPtr
			defer func() {
				*encPtr = encBuf
				putChunkBuffer(encPtr)
			}()
			compPtr = getChunkBuffer(0)
			compBuf = *compPtr
			defer func() {
				*compPtr = compBuf
				putChunkBuffer(compPtr)
			}()
		}

		b.ResetTimer()
		for i := range b.N {
			if !pooled {
				payload = make([]byte, 8+chunkSize)
			}
			binary.LittleEndian.PutUint64(payload[:8], uint64(i*chunkSize))
			copy(payload[8:], plainChunk)

			var toSend []byte
			var sErr error
			if compressed {
				if pooled {
					compBuf = compress.CompressTo(compBuf, payload)
					toSend, sErr = crypt.EncryptAEADTo(encBuf, compBuf, aead)
					encBuf = toSend
				} else {
					comp := compress.Compress(payload)
					toSend, sErr = crypt.EncryptAEAD(comp, aead)
				}
			} else {
				if pooled {
					toSend, sErr = crypt.EncryptAEADTo(encBuf, payload, aead)
					encBuf = toSend
				} else {
					toSend, sErr = crypt.EncryptAEAD(payload, aead)
				}
			}
			if sErr != nil {
				b.Fatal(sErr)
			}
			if sErr = sComm.Send(toSend); sErr != nil {
				b.Fatal(sErr)
			}
		}
		if rErr := <-recvErrCh; rErr != nil {
			b.Fatal(rErr)
		}
		b.StopTimer()
	}

	b.Run("unpooled-uncompressed", func(b *testing.B) { runBench(b, false, false) })
	b.Run("pooled-uncompressed", func(b *testing.B) { runBench(b, true, false) })
	b.Run("unpooled-compressed", func(b *testing.B) { runBench(b, false, true) })
	b.Run("pooled-compressed", func(b *testing.B) { runBench(b, true, true) })
}
