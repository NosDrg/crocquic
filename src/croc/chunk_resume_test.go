package croc

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/schollz/croc/v11/src/models"
	"github.com/schollz/croc/v11/src/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChunkBitmapConcurrentAndMissingRanges(t *testing.T) {
	const chunkSize = int64(models.STREAM_BUFFER_SIZE / 2)
	const fileSize = 70*chunkSize + 12345 // 71 chunks, including short tail chunk
	bm := newChunkBitmap(fileSize, chunkSize)
	require.Equal(t, int64(71), bm.numChunks)

	// Initially all chunks are missing -> compact nil ranges.
	ranges, missing := bm.MissingRanges()
	assert.Nil(t, ranges)
	assert.Equal(t, int64(71), missing)

	// Misaligned offset and short/wrong payload length must be ignored.
	bm.MarkOffset(1, int(chunkSize))
	bm.MarkOffset(0, int(chunkSize)-1)
	bm.MarkOffset(70*chunkSize, int(chunkSize)) // tail chunk is 12345 bytes, not 32768
	assert.Equal(t, int64(0), bm.CompletedCount())

	// Concurrently mark every chunk except 4 specific chunks: 3, 4, 37, 70.
	skipped := map[int64]bool{3: true, 4: true, 37: true, 70: true}
	var wg sync.WaitGroup
	for worker := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for idx := int64(id); idx < bm.numChunks; idx += 4 {
				if skipped[idx] {
					continue
				}
				bm.MarkOffset(idx*chunkSize, int(bm.expectedChunkLen(idx)))
			}
		}(worker)
	}
	wg.Wait()

	assert.Equal(t, int64(67), bm.CompletedCount())
	ranges, missing = bm.MissingRanges()
	assert.Equal(t, int64(4), missing)
	assert.Equal(t, []int64{chunkSize, 3 * chunkSize, 2, 37 * chunkSize, 1, 70 * chunkSize, 1}, ranges)
	assert.Equal(t, []int64{3 * chunkSize, 4 * chunkSize, 37 * chunkSize, 70 * chunkSize}, utils.ChunkRangesToChunks(ranges))

	// Verify MarkAllExceptRanges round-trips cleanly.
	bm2 := newChunkBitmap(fileSize, chunkSize)
	bm2.MarkAllExceptRanges(ranges)
	ranges2, missing2 := bm2.MissingRanges()
	assert.Equal(t, int64(4), missing2)
	assert.Equal(t, ranges, ranges2)
}

func TestChunkChecksumCorruptedPartialResume(t *testing.T) {
	const chunkSize = int64(models.STREAM_BUFFER_SIZE / 2) // 32 KiB
	const fileSize = 64*chunkSize + 7777                   // 65 chunks (2 MiB + tail)

	srcDir := t.TempDir()
	dstDir := t.TempDir()
	t.Chdir(dstDir)
	fileName := "corrupted-resume.bin"
	srcPath := filepath.Join(srcDir, fileName)
	dstPath := filepath.Join(dstDir, fileName)

	srcData := make([]byte, fileSize)
	_, err := rand.Read(srcData)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(srcPath, srcData, 0o600))

	// Pre-populate destination with matching bytes except:
	// - 2 missing (zeroed) chunks: 5 and 40
	// - 2 corrupted (non-zero wrong bytes) chunks: 12 and 64 (short tail chunk)
	dstData := append([]byte(nil), srcData...)
	zeroChunks := []int64{5, 40}
	corruptChunks := []int64{12, 64}
	for _, idx := range zeroChunks {
		start := idx * chunkSize
		end := min(start+chunkSize, fileSize)
		clear(dstData[start:end])
	}
	for _, idx := range corruptChunks {
		start := idx * chunkSize
		end := min(start+chunkSize, fileSize)
		for pos := start; pos < end; pos++ {
			dstData[pos] = srcData[pos] ^ 0xA5
			if dstData[pos] == 0 {
				dstData[pos] = 0x5A
			}
		}
	}
	require.NoError(t, os.WriteFile(dstPath, dstData, 0o600))

	relay := startTestRelay(t, 4)
	secret := fmt.Sprintf("chunk-crc32c-%d", time.Now().UnixNano())

	sender, err := newTestClient(Options{
		IsSender:      true,
		SharedSecret:  secret,
		RelayAddress:  relay.address,
		RelayPassword: "pass123",
		NoPrompt:      true,
		DisableLocal:  true,
		Curve:         "siec",
		Overwrite:     true,
		NoCompress:    true,
	})
	require.NoError(t, err)

	receiver, err := newTestClient(Options{
		IsSender:      false,
		SharedSecret:  secret,
		RelayAddress:  relay.address,
		RelayPassword: "pass123",
		NoPrompt:      true,
		DisableLocal:  true,
		Curve:         "siec",
		Overwrite:     true,
		NoCompress:    true,
	})
	require.NoError(t, err)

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
			t.Fatal("corrupted partial-chunk resume timed out")
		}
	}

	wantOffsets := []int64{5 * chunkSize, 12 * chunkSize, 40 * chunkSize, 64 * chunkSize}
	assert.Equal(t, 4, sender.CurrentFileChunkCount, "sender must retransmit only the 4 missing/corrupted chunks")
	assert.Equal(t, 4, receiver.CurrentFileChunkCount, "receiver must request only the 4 missing/corrupted chunks")
	assert.Equal(t, wantOffsets, utils.ChunkRangesToChunks(sender.CurrentFileChunkRanges))

	gotData, err := os.ReadFile(dstPath)
	require.NoError(t, err)
	assert.Equal(t, sha256.Sum256(srcData), sha256.Sum256(gotData), "full-file SHA-256 mismatch")
	assert.True(t, bytes.Equal(srcData, gotData), "received file bytes mismatch")
}

func TestChunkResumeAutoReconnectMidTransferFourStreams(t *testing.T) {
	const chunkSize = int64(models.STREAM_BUFFER_SIZE / 2) // 32 KiB
	const totalChunks = 96                                 // 3 MiB
	const fileSize = totalChunks * chunkSize

	srcDir := t.TempDir()
	dstDir := t.TempDir()
	t.Chdir(dstDir)
	fileName := "reconnect-four-streams.bin"
	srcPath := filepath.Join(srcDir, fileName)
	dstPath := filepath.Join(dstDir, fileName)

	srcData := make([]byte, fileSize)
	_, err := rand.Read(srcData)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(srcPath, srcData, 0o600))

	relay := startTestRelay(t, 4)
	secret := fmt.Sprintf("chunk-reconnect-4s-%d", time.Now().UnixNano())

	sender, err := newTestClient(Options{
		IsSender:       true,
		SharedSecret:   secret,
		RelayAddress:   relay.address,
		RelayPassword:  "pass123",
		NoPrompt:       true,
		DisableLocal:   true,
		Curve:          "siec",
		Overwrite:      true,
		NoCompress:     true,
		NoMultiplexing: false, // 4 concurrent data streams
		ThrottleUpload: "1M",
	})
	require.NoError(t, err)

	receiver, err := newTestClient(Options{
		IsSender:       false,
		SharedSecret:   secret,
		RelayAddress:   relay.address,
		RelayPassword:  "pass123",
		NoPrompt:       true,
		DisableLocal:   true,
		Curve:          "siec",
		Overwrite:      true,
		NoCompress:     true,
		NoMultiplexing: false, // 4 concurrent data streams
	})
	require.NoError(t, err)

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

	var completedBeforeDrop int64
	dropped := make(chan struct{})
	go func() {
		defer close(dropped)
		// Wait until ~50% of chunks are recorded in receiver's lock-free bitmap,
		// then drop a data stream to trigger Auto-Reconnect.
		ok := waitForReconnectCondition(10*time.Second, func() bool {
			state := receiver.activeReceive.Load()
			if state == nil || state.bitmap == nil {
				return false
			}
			completed := state.bitmap.CompletedCount()
			if completed >= totalChunks/2 {
				completedBeforeDrop = completed
				return sender.connection(1) != nil
			}
			return false
		})
		if !ok {
			return
		}
		sender.connection(1).Close()
	}()

	for range 2 {
		select {
		case err := <-errc:
			require.NoError(t, err)
		case <-time.After(30 * time.Second):
			t.Fatal("mid-transfer 4-stream reconnect timed out")
		}
	}
	<-dropped

	require.GreaterOrEqual(t, completedBeforeDrop, int64(totalChunks/2), "drop should occur after at least 50%% of chunks")
	assert.NotEqual(t, sender.baseRoomName, sender.Options.RoomName, "transfer should have auto-reconnected")
	assert.Greater(t, sender.CurrentFileChunkCount, 0, "reconnect should have sent remaining chunks")
	assert.Less(t, sender.CurrentFileChunkCount, totalChunks, "already-completed chunks must not be re-sent after reconnect")
	assert.LessOrEqual(t, int64(sender.CurrentFileChunkCount), totalChunks-completedBeforeDrop,
		"retransmitted chunk count should be bounded by uncompleted chunks at disconnect")

	gotData, err := os.ReadFile(dstPath)
	require.NoError(t, err)
	assert.Equal(t, sha256.Sum256(srcData), sha256.Sum256(gotData), "full-file SHA-256 mismatch")
	assert.True(t, bytes.Equal(srcData, gotData), "received file bytes mismatch")
}

func TestChunkResumeBackwardCompatibilityLegacyPeer(t *testing.T) {
	const chunkSize = int64(models.STREAM_BUFFER_SIZE / 2)
	const fileSize = 32 * chunkSize // 1 MiB

	cases := []struct {
		name           string
		legacySender   bool
		legacyReceiver bool
	}{
		{name: "legacy-sender", legacySender: true},
		{name: "legacy-receiver", legacyReceiver: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srcDir := t.TempDir()
			dstDir := t.TempDir()
			t.Chdir(dstDir)
			fileName := tc.name + ".bin"
			srcPath := filepath.Join(srcDir, fileName)
			dstPath := filepath.Join(dstDir, fileName)

			srcData := make([]byte, fileSize)
			_, err := rand.Read(srcData)
			require.NoError(t, err)
			// Ensure no randomly generated chunk is accidentally all-zero.
			for i := int64(0); i < 32; i++ {
				if srcData[i*chunkSize] == 0 {
					srcData[i*chunkSize] = 1
				}
			}
			require.NoError(t, os.WriteFile(srcPath, srcData, 0o600))

			// Pre-populate destination with 2 missing (zeroed) chunks: 4 and 19.
			dstData := append([]byte(nil), srcData...)
			clear(dstData[4*chunkSize : 5*chunkSize])
			clear(dstData[19*chunkSize : 20*chunkSize])
			require.NoError(t, os.WriteFile(dstPath, dstData, 0o600))

			relay := startTestRelay(t, 2)
			secret := fmt.Sprintf("chunk-legacy-%s-%d", tc.name, time.Now().UnixNano())

			sender, err := newTestClient(Options{
				IsSender:      true,
				SharedSecret:  secret,
				RelayAddress:  relay.address,
				RelayPassword: "pass123",
				NoPrompt:      true,
				DisableLocal:  true,
				Curve:         "siec",
				Overwrite:     true,
				NoCompress:    true,
			})
			require.NoError(t, err)
			sender.chunkResume.disableCRC32C = tc.legacySender

			receiver, err := newTestClient(Options{
				IsSender:      false,
				SharedSecret:  secret,
				RelayAddress:  relay.address,
				RelayPassword: "pass123",
				NoPrompt:      true,
				DisableLocal:  true,
				Curve:         "siec",
				Overwrite:     true,
				NoCompress:    true,
			})
			require.NoError(t, err)
			receiver.chunkResume.disableCRC32C = tc.legacyReceiver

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
					t.Fatalf("%s timed out", tc.name)
				}
			}

			assert.Equal(t, 2, sender.CurrentFileChunkCount, "legacy resume should retransmit only the 2 zeroed chunks")
			assert.True(t, slices.Equal([]int64{4 * chunkSize, 19 * chunkSize}, utils.ChunkRangesToChunks(sender.CurrentFileChunkRanges)))

			gotData, err := os.ReadFile(dstPath)
			require.NoError(t, err)
			assert.Equal(t, sha256.Sum256(srcData), sha256.Sum256(gotData), "full-file SHA-256 mismatch")
		})
	}
}
