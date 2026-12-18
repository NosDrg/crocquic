package croc

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math/bits"
	"os"
	"sync"
	"sync/atomic"

	log "github.com/schollz/croc/v11/src/logger"
	"github.com/schollz/croc/v11/src/message"
	"github.com/schollz/croc/v11/src/models"
	"github.com/schollz/croc/v11/src/utils"
)

const (
	chunkCRC32CFeature                     = "chunk-crc32c-v1"
	typeChunkChecksumRequest  message.Type = "chunk-crc32c-req"
	typeChunkChecksumResponse message.Type = "chunk-crc32c-resp"
	// maxChunkChecksumBatch caps each CRC32C exchange at 262,144 chunks
	// (1 MiB of 4-byte CRCs, covering 8 GiB of file data per round-trip).
	maxChunkChecksumBatch int64 = 262144
)

var crc32cTable = crc32.MakeTable(crc32.Castagnoli)

type chunkChecksumRequest struct {
	FileIndex  int   `json:"i"`
	StartChunk int64 `json:"s"`
	Count      int64 `json:"c"`
	ChunkSize  int64 `json:"cs,omitempty"`
}

type chunkChecksumResponse struct {
	FileIndex  int   `json:"i"`
	StartChunk int64 `json:"s"`
	Count      int64 `json:"c"`
	ChunkSize  int64 `json:"cs,omitempty"`
}

// chunkBitmap tracks completed/verified fixed-size chunks for a single file
// using lock-free atomic bit operations so concurrent receiveData workers can
// record progress without acquiring receiveMutex.
type chunkBitmap struct {
	fileSize   int64
	chunkSize  int64
	numChunks  int64
	fromCRC32C bool
	words      []atomic.Uint64
}

func newChunkBitmap(fileSize, chunkSize int64) *chunkBitmap {
	if fileSize <= 0 || chunkSize <= 0 {
		return &chunkBitmap{fileSize: fileSize, chunkSize: chunkSize}
	}
	numChunks := (fileSize + chunkSize - 1) / chunkSize
	wordCount := (numChunks + 63) / 64
	return &chunkBitmap{
		fileSize:  fileSize,
		chunkSize: chunkSize,
		numChunks: numChunks,
		words:     make([]atomic.Uint64, wordCount),
	}
}

func (b *chunkBitmap) expectedChunkLen(idx int64) int64 {
	if b == nil || idx < 0 || idx >= b.numChunks {
		return 0
	}
	offset := idx * b.chunkSize
	rem := b.fileSize - offset
	if rem >= b.chunkSize {
		return b.chunkSize
	}
	return rem
}

// MarkChunk atomically marks chunk index idx as complete/verified.
func (b *chunkBitmap) MarkChunk(idx int64) {
	if b == nil || idx < 0 || idx >= b.numChunks {
		return
	}
	b.words[idx>>6].Or(uint64(1) << uint(idx&63))
}

// MarkOffset atomically marks the chunk starting at byte offset if it is
// chunk-aligned and has the exact expected byte length for that chunk.
func (b *chunkBitmap) MarkOffset(offset int64, payloadLen int) {
	if b == nil || b.chunkSize <= 0 || offset < 0 || offset%b.chunkSize != 0 {
		return
	}
	idx := offset / b.chunkSize
	if int64(payloadLen) != b.expectedChunkLen(idx) {
		return
	}
	b.MarkChunk(idx)
}

// Has reports whether chunk index idx is marked complete/verified.
func (b *chunkBitmap) Has(idx int64) bool {
	if b == nil || idx < 0 || idx >= b.numChunks {
		return false
	}
	return (b.words[idx>>6].Load() & (uint64(1) << uint(idx&63))) != 0
}

// CompletedCount returns the number of chunks currently marked complete.
func (b *chunkBitmap) CompletedCount() int64 {
	if b == nil {
		return 0
	}
	var count int64
	for i := range b.words {
		count += int64(bits.OnesCount64(b.words[i].Load()))
	}
	return count
}

// MissingRanges encodes all unset chunks in croc's [chunkSize, start, count, ...]
// wire format and returns the total count of missing chunks. When all chunks are
// missing, ranges is nil (croc's compact full-file representation).
func (b *chunkBitmap) MissingRanges() (ranges []int64, missingCount int64) {
	if b == nil || b.numChunks <= 0 {
		return nil, 0
	}
	var runStart, runCount int64
	flush := func() {
		if runCount == 0 {
			return
		}
		if len(ranges) == 0 {
			ranges = append(ranges, b.chunkSize)
		}
		ranges = append(ranges, runStart*b.chunkSize, runCount)
		runCount = 0
	}
	for idx := int64(0); idx < b.numChunks; idx++ {
		if !b.Has(idx) {
			if runCount == 0 {
				runStart = idx
			}
			runCount++
			missingCount++
		} else {
			flush()
		}
	}
	flush()
	if missingCount == b.numChunks {
		return nil, missingCount
	}
	return ranges, missingCount
}

// MarkAllExceptRanges sets every chunk bit except those covered by missingRanges.
// Used to seed the in-memory bitmap when falling back to legacy MissingChunks.
func (b *chunkBitmap) MarkAllExceptRanges(missingRanges []int64) {
	if b == nil || b.numChunks <= 0 || len(missingRanges) == 0 {
		return
	}
	for idx := int64(0); idx < b.numChunks; idx++ {
		if !utils.ChunkRangesContain(missingRanges, idx*b.chunkSize) {
			b.MarkChunk(idx)
		}
	}
}

type chunkResumeKey struct {
	destination string
	size        int64
	hashHex     string
}

func makeChunkResumeKey(destination string, file FileInfo) chunkResumeKey {
	return chunkResumeKey{
		destination: destination,
		size:        file.Size,
		hashHex:     hex.EncodeToString(file.Hash),
	}
}

type chunkChecksumPending struct {
	fileIndex   int
	key         chunkResumeKey
	destPath    string
	chunkSize   int64
	totalChunks int64
	nextChunk   int64
	bitmap      *chunkBitmap
}

type chunkResumeState struct {
	mu            sync.Mutex
	peerCRC32C    bool
	disableCRC32C bool // test hook to simulate a legacy peer without chunk-crc32c-v1
	bitmaps       map[chunkResumeKey]*chunkBitmap
	pending       *chunkChecksumPending
}

func (s *chunkResumeState) resetAttempt() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.peerCRC32C = false
	s.pending = nil
}

func (s *chunkResumeState) setPeerCRC32C(supported bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.peerCRC32C = supported
}

func (s *chunkResumeState) hasPeerCRC32C() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.peerCRC32C && !s.disableCRC32C
}

func (s *chunkResumeState) getBitmap(key chunkResumeKey) *chunkBitmap {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bitmaps == nil {
		return nil
	}
	return s.bitmaps[key]
}

func (s *chunkResumeState) setBitmap(key chunkResumeKey, bm *chunkBitmap) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bitmaps == nil {
		s.bitmaps = make(map[chunkResumeKey]*chunkBitmap)
	}
	s.bitmaps[key] = bm
}

func (s *chunkResumeState) deleteBitmap(key chunkResumeKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.bitmaps, key)
}

func (c *Client) chunkCRC32CAdvertised() bool {
	c.chunkResume.mu.Lock()
	defer c.chunkResume.mu.Unlock()
	return !c.chunkResume.disableCRC32C
}

func (c *Client) clearFileChunkBitmap(file FileInfo) {
	_, pathToFile, err := normalizeReceiveFilePath(file.FolderRemote, file.Name)
	if err != nil {
		return
	}
	c.chunkResume.deleteBitmap(makeChunkResumeKey(pathToFile, file))
}

// prepareChunkResume ensures that before requesting a pre-existing partial file,
// the receiver either reuses its in-memory verified-chunk bitmap (Auto-Reconnect)
// or completes CRC32C verification against the sender when chunk-crc32c-v1 was
// negotiated. Returns pending=true while awaiting a sender CRC32C batch.
func (c *Client) prepareChunkResume(index int, file FileInfo) (pending bool, err error) {
	if file.Size <= 0 || file.Symlink != "" {
		return false, nil
	}
	_, pathToFile, err := normalizeReceiveFilePath(file.FolderRemote, file.Name)
	if err != nil {
		return false, err
	}
	root, err := c.receiveFilesystem()
	if err != nil {
		return false, err
	}
	stat, err := root.Lstat(pathToFile)
	key := makeChunkResumeKey(pathToFile, file)
	if err != nil || !stat.Mode().IsRegular() || stat.Size() != file.Size {
		c.chunkResume.deleteBitmap(key)
		return false, nil
	}

	chunkSize := int64(models.STREAM_BUFFER_SIZE / 2)
	if bm := c.chunkResume.getBitmap(key); bm != nil && bm.fileSize == file.Size && bm.chunkSize == chunkSize {
		_, missing := bm.MissingRanges()
		if missing > 0 {
			return false, nil
		}
		// Full-file hash just failed in preflightReceiveFile, yet the bitmap
		// thought all chunks were present. If it came from CRC32C verification,
		// fall back to full-file transfer; otherwise re-verify with CRC32C.
		if bm.fromCRC32C {
			c.chunkResume.setBitmap(key, newChunkBitmap(file.Size, chunkSize))
			return false, nil
		}
		c.chunkResume.deleteBitmap(key)
	}

	if !c.chunkResume.hasPeerCRC32C() {
		return false, nil
	}

	c.chunkResume.mu.Lock()
	if c.chunkResume.pending != nil {
		if c.chunkResume.pending.fileIndex == index && c.chunkResume.pending.key == key {
			c.chunkResume.mu.Unlock()
			return true, nil
		}
		c.chunkResume.pending = nil
	}
	bm := newChunkBitmap(file.Size, chunkSize)
	state := &chunkChecksumPending{
		fileIndex:   index,
		key:         key,
		destPath:    pathToFile,
		chunkSize:   chunkSize,
		totalChunks: bm.numChunks,
		nextChunk:   0,
		bitmap:      bm,
	}
	c.chunkResume.pending = state
	c.chunkResume.mu.Unlock()

	if err := c.sendChunkChecksumRequest(state); err != nil {
		c.chunkResume.mu.Lock()
		if c.chunkResume.pending == state {
			c.chunkResume.pending = nil
		}
		c.chunkResume.mu.Unlock()
		return false, err
	}
	return true, nil
}

func (c *Client) sendChunkChecksumRequest(state *chunkChecksumPending) error {
	count := min(maxChunkChecksumBatch, state.totalChunks-state.nextChunk)
	reqBytes, err := json.Marshal(chunkChecksumRequest{
		FileIndex:  state.fileIndex,
		StartChunk: state.nextChunk,
		Count:      count,
		ChunkSize:  state.chunkSize,
	})
	if err != nil {
		return err
	}
	return message.Send(c.connection(0), c.Key, message.Message{
		Type:  typeChunkChecksumRequest,
		Bytes: reqBytes,
	})
}

func (c *Client) processChunkChecksumRequest(m message.Message) error {
	if !c.Options.IsSender || !c.chunkCRC32CAdvertised() {
		return errors.New("unexpected chunk checksum request")
	}
	var req chunkChecksumRequest
	if err := json.Unmarshal(m.Bytes, &req); err != nil {
		return fmt.Errorf("decode chunk checksum request: %w", err)
	}
	if req.FileIndex < 0 || req.FileIndex >= len(c.FilesToTransfer) {
		return fmt.Errorf("invalid chunk checksum file index %d", req.FileIndex)
	}
	fileInfo := c.FilesToTransfer[req.FileIndex]
	chunkSize := req.ChunkSize
	if chunkSize <= 0 {
		chunkSize = int64(models.STREAM_BUFFER_SIZE / 2)
	}
	if chunkSize != int64(models.STREAM_BUFFER_SIZE/2) {
		return fmt.Errorf("unsupported chunk checksum size %d", chunkSize)
	}
	totalChunks := int64(0)
	if fileInfo.Size > 0 {
		totalChunks = (fileInfo.Size + chunkSize - 1) / chunkSize
	}
	if req.StartChunk < 0 || req.Count <= 0 || req.Count > maxChunkChecksumBatch || req.StartChunk+req.Count > totalChunks {
		return fmt.Errorf("invalid chunk checksum range [%d, %d) for total %d", req.StartChunk, req.StartChunk+req.Count, totalChunks)
	}
	if err := c.validateSourceUnchanged(req.FileIndex); err != nil {
		return err
	}

	checksums, err := computeFileChunkCRC32C(sourceFilePath(fileInfo), fileInfo.Size, chunkSize, req.StartChunk, req.Count)
	if err != nil {
		return err
	}
	if err := c.validateSourceUnchanged(req.FileIndex); err != nil {
		return err
	}

	respBytes, err := json.Marshal(chunkChecksumResponse{
		FileIndex:  req.FileIndex,
		StartChunk: req.StartChunk,
		Count:      req.Count,
		ChunkSize:  chunkSize,
	})
	if err != nil {
		return err
	}
	return message.Send(c.connection(0), c.Key, message.Message{
		Type:   typeChunkChecksumResponse,
		Bytes:  respBytes,
		Bytes2: checksums,
	})
}

func (c *Client) processChunkChecksumResponse(m message.Message) error {
	if c.Options.IsSender || !c.chunkResume.hasPeerCRC32C() {
		return errors.New("unexpected chunk checksum response")
	}
	var resp chunkChecksumResponse
	if err := json.Unmarshal(m.Bytes, &resp); err != nil {
		return fmt.Errorf("decode chunk checksum response: %w", err)
	}
	c.chunkResume.mu.Lock()
	state := c.chunkResume.pending
	c.chunkResume.mu.Unlock()
	if state == nil || resp.FileIndex != state.fileIndex || resp.StartChunk != state.nextChunk {
		return fmt.Errorf("unexpected chunk checksum response for file %d chunk %d", resp.FileIndex, resp.StartChunk)
	}
	if resp.Count <= 0 || resp.Count > maxChunkChecksumBatch || resp.StartChunk+resp.Count > state.totalChunks {
		return fmt.Errorf("invalid chunk checksum response count %d", resp.Count)
	}
	if int64(len(m.Bytes2)) != resp.Count*4 {
		return fmt.Errorf("chunk checksum payload length %d does not match count %d", len(m.Bytes2), resp.Count)
	}

	root, err := c.receiveFilesystem()
	if err != nil {
		return err
	}
	f, err := root.Open(state.destPath)
	if err != nil {
		return err
	}
	err = verifyFileChunksCRC32C(f, state.bitmap, resp.StartChunk, resp.Count, m.Bytes2)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}

	state.nextChunk = resp.StartChunk + resp.Count
	if state.nextChunk < state.totalChunks {
		return c.sendChunkChecksumRequest(state)
	}

	state.bitmap.fromCRC32C = true
	completed := state.bitmap.CompletedCount()
	missing := state.totalChunks - completed
	c.chunkResume.mu.Lock()
	if c.chunkResume.pending == state {
		c.chunkResume.pending = nil
	}
	if c.chunkResume.bitmaps == nil {
		c.chunkResume.bitmaps = make(map[chunkResumeKey]*chunkBitmap)
	}
	c.chunkResume.bitmaps[state.key] = state.bitmap
	c.chunkResume.mu.Unlock()

	log.Infof("QUIC chunk-crc32c resume file=%q verified_chunks=%d retransmit_chunks=%d total_chunks=%d",
		state.destPath, completed, missing, state.totalChunks)
	return nil
}

// computeFileChunkCRC32C reads count chunks starting at startChunk from path
// and returns a packed little-endian uint32 CRC32C slice (4 bytes per chunk).
func computeFileChunkCRC32C(path string, fileSize, chunkSize, startChunk, count int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if _, err := f.Seek(startChunk*chunkSize, io.SeekStart); err != nil {
		return nil, err
	}
	buf := make([]byte, chunkSize)
	out := make([]byte, count*4)
	for i := int64(0); i < count; i++ {
		chunkIdx := startChunk + i
		expected := chunkSize
		if rem := fileSize - chunkIdx*chunkSize; rem < expected {
			expected = rem
		}
		n, err := io.ReadFull(f, buf[:expected])
		if err != nil {
			return nil, fmt.Errorf("read chunk %d for CRC32C: %w", chunkIdx, err)
		}
		sum := crc32.Checksum(buf[:n], crc32cTable)
		binary.LittleEndian.PutUint32(out[i*4:i*4+4], sum)
	}
	return out, nil
}

// verifyFileChunksCRC32C compares count on-disk chunks starting at startChunk
// against expectedCRCs (packed little-endian uint32s) and marks matching chunks
// in bitmap.
func verifyFileChunksCRC32C(r io.ReadSeeker, bitmap *chunkBitmap, startChunk, count int64, expectedCRCs []byte) error {
	if _, err := r.Seek(startChunk*bitmap.chunkSize, io.SeekStart); err != nil {
		return err
	}
	buf := make([]byte, bitmap.chunkSize)
	for i := int64(0); i < count; i++ {
		chunkIdx := startChunk + i
		expectedLen := bitmap.expectedChunkLen(chunkIdx)
		n, err := io.ReadFull(r, buf[:expectedLen])
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("verify chunk %d CRC32C: %w", chunkIdx, err)
		}
		if int64(n) != expectedLen {
			continue
		}
		want := binary.LittleEndian.Uint32(expectedCRCs[i*4 : i*4+4])
		got := crc32.Checksum(buf[:n], crc32cTable)
		if got == want {
			bitmap.MarkChunk(chunkIdx)
		}
	}
	return nil
}
