package croc

import (
	"sync"

	"github.com/schollz/croc/v11/src/models"
)

const (
	// defaultChunkBufCap holds a 32 KiB transfer chunk plus its 8-byte offset
	// prefix, compression expansion slack, and AES-GCM nonce/tag overhead.
	defaultChunkBufCap = models.STREAM_BUFFER_SIZE/2 + 1024
	// maxPooledChunkBufCap bounds pooled slice capacity so unusually large
	// frames are garbage-collected instead of retained in the pool.
	maxPooledChunkBufCap = models.STREAM_BUFFER_SIZE + 4096
)

// chunkBufferPool stores *[]byte pointers (avoiding interface-boxing
// allocations) for send/receive data worker scratch buffers.
var chunkBufferPool = sync.Pool{
	New: func() any {
		buf := make([]byte, defaultChunkBufCap)
		return &buf
	},
}

// getChunkBuffer returns a pooled *[]byte with length set to size. If the
// pooled capacity is smaller than size, a fresh slice is allocated.
func getChunkBuffer(size int) *[]byte {
	bufPtr := chunkBufferPool.Get().(*[]byte)
	buf := *bufPtr
	buf = buf[:cap(buf)]
	if cap(buf) < size {
		buf = make([]byte, size)
	}
	*bufPtr = buf[:size]
	return bufPtr
}

// putChunkBuffer resets the slice length to its full capacity and returns it
// to chunkBufferPool, discarding nil or oversized buffers.
func putChunkBuffer(bufPtr *[]byte) {
	if bufPtr == nil {
		return
	}
	buf := *bufPtr
	if cap(buf) == 0 || cap(buf) > maxPooledChunkBufCap {
		return
	}
	*bufPtr = buf[:cap(buf)]
	chunkBufferPool.Put(bufPtr)
}
