package croc

import (
	"errors"
	"os"
	"sync"
	"sync/atomic"

	"github.com/schollz/croc/v11/src/comm"
	log "github.com/schollz/croc/v11/src/logger"
	"github.com/schollz/croc/v11/src/models"
	"github.com/schollz/croc/v11/src/utils"
)

const (
	// senderChunkBatchSize is the number of consecutive 32 KiB chunks claimed
	// per queue lock acquisition on large files (256 KiB per lock).
	senderChunkBatchSize = 8
	// minChunksForBatching preserves single-chunk load balancing for small files.
	minChunksForBatching = 64
)

// requestedChunkQueue assigns every requested file offset to exactly one
// worker. Workers may join after transfer start without changing ownership of
// chunks already claimed by another connection. Offsets are generated from the
// chunk ranges as they are claimed, so the queue does not grow with the file.
type requestedChunkQueue struct {
	workers    sync.WaitGroup
	compressed bool
	progress   func(int64, int)
	mu         sync.Mutex
	ranges     []int64
	next       int   // index of the current range start in ranges
	step       int64 // chunks already claimed from the current range
	total      int64
	completed  atomic.Int64
	done       sync.Once
	onDone     func()
}

func newRequestedChunkQueue(ranges []int64, fileSize, chunkSize int64, onDone func()) *requestedChunkQueue {
	if len(ranges) == 0 {
		ranges = []int64{chunkSize, 0, int64(utils.ChunkRangesCount(nil, fileSize, chunkSize))}
	}
	queue := &requestedChunkQueue{ranges: ranges, next: 1, onDone: onDone}
	// claim hands out exactly total offsets, otherwise onDone would never run
	for i := 2; i < len(ranges); i += 2 {
		if ranges[i] > 0 {
			queue.total += ranges[i]
		}
	}
	if queue.total == 0 {
		queue.signalDone()
	}
	return queue
}

func (q *requestedChunkQueue) claim() (int64, bool) {
	start, _, count := q.claimBatch(1)
	if count == 0 {
		return 0, false
	}
	return start, true
}

// claimBatch reserves up to maxBatch consecutive chunk offsets from the current
// range under a single lock acquisition to reduce contention across workers.
func (q *requestedChunkQueue) claimBatch(maxBatch int) (startOffset int64, stride int64, count int) {
	if maxBatch < 1 {
		maxBatch = 1
	}
	if q.total < minChunksForBatching {
		maxBatch = 1
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for ; q.next+1 < len(q.ranges); q.next += 2 {
		avail := q.ranges[q.next+1] - q.step
		if avail > 0 {
			take := int64(maxBatch)
			if avail < take {
				take = avail
			}
			stride = q.ranges[0]
			startOffset = q.ranges[q.next] + q.step*stride
			q.step += take
			return startOffset, stride, int(take)
		}
		q.step = 0
	}
	return 0, 0, 0
}

func (q *requestedChunkQueue) complete() {
	if q.completed.Add(1) == q.total {
		q.signalDone()
	}
}

func (q *requestedChunkQueue) signalDone() {
	q.done.Do(func() {
		if q.onDone != nil {
			q.onDone()
		}
	})
}

func (c *Client) startSenderChunkQueue(attempt *transferAttemptState, file *os.File) {
	c.startSenderUnit(attempt, file, c.FilesToTransfer[c.FilesToTransferCurrentNum].Size,
		c.currentFileUsesCompression(), c.CurrentFileChunkRanges, nil)
}

func (c *Client) startSenderUnit(attempt *transferAttemptState, file *os.File, size int64, compressed bool, ranges []int64, progress func(int64, int)) {
	queue := newRequestedChunkQueue(
		ranges,
		size,
		models.STREAM_BUFFER_SIZE/2,
		func() {
			log.Debug("closing file")
			if err := file.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
				log.Errorf("error closing file: %v", err)
			}
		},
	)
	queue.compressed = compressed
	queue.progress = progress
	c.senderDataMu.Lock()
	c.senderChunkQueue = queue
	c.senderDataAttempt = attempt
	c.senderDataFile = file
	c.senderDataWorkers = make(map[*comm.Comm]struct{})
	c.senderWorkerSequence = 0
	c.senderDataMu.Unlock()

	connections := c.connectionsSnapshot()
	if len(connections) > 0 {
		connections = connections[1:]
	}
	for i, connection := range connections {
		if connection != nil {
			log.Debugf("starting sending over comm %d", i)
			c.startLateSenderWorker(connection, attempt)
		}
	}
}

func (c *Client) startLateSenderWorker(dataConn *comm.Comm, expectedAttempt *transferAttemptState) {
	if dataConn == nil {
		return
	}
	c.senderDataMu.Lock()
	queue, file, attempt := c.senderChunkQueue, c.senderDataFile, c.senderDataAttempt
	if queue == nil || file == nil || attempt == nil || attempt != expectedAttempt {
		c.senderDataMu.Unlock()
		return
	}
	if _, exists := c.senderDataWorkers[dataConn]; exists {
		c.senderDataMu.Unlock()
		return
	}
	c.senderDataWorkers[dataConn] = struct{}{}
	workerID := c.senderWorkerSequence
	c.senderWorkerSequence++
	queue.workers.Add(1)
	c.senderDataMu.Unlock()
	go func() { defer queue.workers.Done(); c.sendData(workerID, dataConn, file, queue, attempt) }()
}

// Detach under the same lock used to admit late workers, then join every
// admitted worker before a new payload may use these untagged data frames.
func (c *Client) joinSenderUnit() {
	c.senderDataMu.Lock()
	queue := c.senderChunkQueue
	c.senderChunkQueue, c.senderDataFile, c.senderDataAttempt = nil, nil, nil
	c.senderDataMu.Unlock()
	if queue != nil {
		queue.workers.Wait()
	}
}
