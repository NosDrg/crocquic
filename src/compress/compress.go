package compress

import (
	"bytes"
	"compress/flate"
	"errors"
	"fmt"
	"io"
	"sync"

	log "github.com/schollz/croc/v11/src/logger"
)

// ErrDecompressedSizeExceeded indicates that decompressed data exceeded the
// caller-provided output limit.
var ErrDecompressedSizeExceeded = errors.New("decompressed data exceeds maximum size")

type resettableReadCloser interface {
	io.ReadCloser
	flate.Resetter
}

// emptyByteReader is a stateless, zero-allocation io.Reader/io.ByteReader used
// to detach pooled flate readers from caller buffers before returning them.
type emptyByteReader struct{}

func (emptyByteReader) Read([]byte) (int, error) { return 0, io.EOF }
func (emptyByteReader) ReadByte() (byte, error)  { return 0, io.EOF }

// sliceWriter appends compressed or decompressed bytes directly into a
// caller-supplied slice without allocating a bytes.Buffer per chunk.
type sliceWriter struct {
	buf []byte
}

func (w *sliceWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	return len(p), nil
}

const decompressCopyBufSize = 32 * 1024

var (
	huffmanWriterPool = sync.Pool{
		New: func() any {
			writer, err := flate.NewWriter(io.Discard, flate.HuffmanOnly)
			if err != nil {
				panic(err)
			}
			return writer
		},
	}

	readerPool = sync.Pool{
		New: func() any {
			return flate.NewReader(emptyByteReader{}).(resettableReadCloser)
		},
	}

	sliceWriterPool = sync.Pool{
		New: func() any {
			return new(sliceWriter)
		},
	}

	bytesReaderPool = sync.Pool{
		New: func() any {
			return bytes.NewReader(nil)
		},
	}

	decompressCopyBufPool = sync.Pool{
		New: func() any {
			buf := make([]byte, decompressCopyBufSize)
			return &buf
		},
	}
)

// CompressWithOption returns compressed data using the specified level
func CompressWithOption(src []byte, level int) []byte {
	compressedData := new(bytes.Buffer)
	compress(src, compressedData, level)
	return compressedData.Bytes()
}

// Compress returns a compressed byte slice.
func Compress(src []byte) []byte {
	return CompressTo(nil, src)
}

// CompressTo compresses src while reusing dst's backing array when possible.
func CompressTo(dst, src []byte) []byte {
	sw := sliceWriterPool.Get().(*sliceWriter)
	if cap(dst) < len(src) {
		sw.buf = make([]byte, 0, len(src))
	} else {
		sw.buf = dst[:0]
	}
	compressor := huffmanWriterPool.Get().(*flate.Writer)
	compressor.Reset(sw)
	if _, err := compressor.Write(src); err != nil {
		log.Debugf("error writing data: %v", err)
	}
	if err := compressor.Close(); err != nil {
		log.Debugf("error closing compressor: %v", err)
	}
	compressor.Reset(io.Discard)
	huffmanWriterPool.Put(compressor)
	out := sw.buf
	sw.buf = nil
	sliceWriterPool.Put(sw)
	return out
}

// Decompress returns a decompressed byte slice no larger than maxOutputSize.
func Decompress(src []byte, maxOutputSize int64) ([]byte, error) {
	return DecompressTo(nil, src, maxOutputSize)
}

// DecompressTo decompresses src while reusing dst's backing array when
// possible. The returned data is always bounded by maxOutputSize.
func DecompressTo(dst, src []byte, maxOutputSize int64) ([]byte, error) {
	if maxOutputSize < 0 {
		return nil, fmt.Errorf("maximum decompressed size must be non-negative: %d", maxOutputSize)
	}

	sw := sliceWriterPool.Get().(*sliceWriter)
	sw.buf = dst[:0]
	defer func() {
		sw.buf = nil
		sliceWriterPool.Put(sw)
	}()

	reader := bytesReaderPool.Get().(*bytes.Reader)
	reader.Reset(src)
	defer func() {
		reader.Reset(nil)
		bytesReaderPool.Put(reader)
	}()

	if err := decompress(reader, sw, maxOutputSize); err != nil {
		return nil, err
	}
	return sw.buf, nil
}

// compress uses flate to compress a byte slice to a corresponding level
func compress(src []byte, dest io.Writer, level int) {
	compressor, err := flate.NewWriter(dest, level)
	if err != nil {
		log.Debugf("error level data: %v", err)
		return
	}
	if _, err := compressor.Write(src); err != nil {
		log.Debugf("error writing data: %v", err)
	}
	compressor.Close()
}

// decompress uses flate to decompress an io.Reader while bounding the number
// of bytes written to dest.
func decompress(src io.Reader, dest io.Writer, maxOutputSize int64) (err error) {
	decompressor := readerPool.Get().(resettableReadCloser)
	if err := decompressor.Reset(src, nil); err != nil {
		readerPool.Put(decompressor)
		return fmt.Errorf("reset decompressor: %w", err)
	}
	defer func() {
		if closeErr := decompressor.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close decompressor: %w", closeErr))
		}
		// Avoid retaining the caller's compressed byte slice while pooled.
		if resetErr := decompressor.Reset(emptyByteReader{}, nil); resetErr == nil {
			readerPool.Put(decompressor)
		}
	}()

	bufPtr := decompressCopyBufPool.Get().(*[]byte)
	defer decompressCopyBufPool.Put(bufPtr)
	scratch := (*bufPtr)[:cap(*bufPtr)]

	remaining := maxOutputSize
	for remaining > 0 {
		readBuf := scratch
		if int64(len(readBuf)) > remaining {
			readBuf = readBuf[:remaining]
		}
		n, readErr := decompressor.Read(readBuf)
		if n > 0 {
			if _, writeErr := dest.Write(readBuf[:n]); writeErr != nil {
				return fmt.Errorf("decompress data: %w", writeErr)
			}
			remaining -= int64(n)
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return fmt.Errorf("decompress data: %w", readErr)
		}
	}

	// Probe the decompressor without writing another byte to distinguish output
	// that exactly matched the limit from output that would exceed it.
	n, readErr := io.ReadFull(decompressor, scratch[:1])
	if n > 0 {
		return ErrDecompressedSizeExceeded
	}
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return fmt.Errorf("decompress data: %w", readErr)
	}
	return nil
}
