package capture

import (
	"errors"
	"sync"
)

const (
	DefaultStreamLimit = 64 * 1024
	MaxStreamLimit     = 1024 * 1024
)

var ErrInvalidLimit = errors.New("capture limit must be between 0 and 1 MiB")

// Snapshot represents a consistent copy of captured output.
type Snapshot struct {
	Data       []byte
	TotalBytes uint64
	Truncated  bool
}

// LimitedBuffer retains at most limit bytes while continuing to accept
// writes after the limit is reached.
//
// Continuing to accept writes is intentional: it allows os/exec to drain
// the child's output pipe rather than blocking the child when the capture
// limit is reached.
type LimitedBuffer struct {
	mu        sync.Mutex
	limit     int
	data      []byte
	total     uint64
	truncated bool
}

// NewLimitedBuffer creates a bounded output collector.
func NewLimitedBuffer(limit int) (*LimitedBuffer, error) {
	if limit < 0 || limit > MaxStreamLimit {
		return nil, ErrInvalidLimit
	}

	return &LimitedBuffer{
		limit: limit,
		data:  make([]byte, 0, limit),
	}, nil
}

// Write implements io.Writer.
//
// It always reports the complete input as consumed, even when some bytes
// cannot be retained. This prevents output-pipe backpressure after truncation.
func (b *LimitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	inputLength := len(p)

	if inputLength == 0 {
		return 0, nil
	}

	const maxUint64 = ^uint64(0)

	if uint64(inputLength) > maxUint64-b.total {
		b.total = maxUint64
	} else {
		b.total += uint64(inputLength)
	}

	remaining := b.limit - len(b.data)

	keep := inputLength
	if keep > remaining {
		keep = remaining
	}

	if keep > 0 {
		b.data = append(b.data, p[:keep]...)
	}

	if keep < inputLength {
		b.truncated = true
	}

	return inputLength, nil
}

// Snapshot returns an independent copy of the captured bytes and metadata.
func (b *LimitedBuffer) Snapshot() Snapshot {
	b.mu.Lock()
	defer b.mu.Unlock()

	data := make([]byte, len(b.data))
	copy(data, b.data)

	return Snapshot{
		Data:       data,
		TotalBytes: b.total,
		Truncated:  b.truncated,
	}
}

// Len returns the number of retained bytes.
func (b *LimitedBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()

	return len(b.data)
}
