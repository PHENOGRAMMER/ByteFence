package capture

import (
	"bytes"
	"errors"
	"sync"
	"testing"
)

func TestNewLimitedBuffer(t *testing.T) {
	tests := []struct {
		name    string
		limit   int
		wantErr bool
	}{
		{"zero limit", 0, false},
		{"small limit", 128, false},
		{"default limit", DefaultStreamLimit, false},
		{"maximum limit", MaxStreamLimit, false},
		{"negative limit", -1, true},
		{"above maximum", MaxStreamLimit + 1, true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			buffer, err := NewLimitedBuffer(test.limit)

			if test.wantErr {
				if !errors.Is(err, ErrInvalidLimit) {
					t.Fatalf("error = %v, want %v", err, ErrInvalidLimit)
				}
				return
			}

			if err != nil {
				t.Fatalf("NewLimitedBuffer(): %v", err)
			}

			if buffer.Len() != 0 {
				t.Fatalf("initial length = %d, want 0", buffer.Len())
			}
		})
	}
}

func TestLimitedBufferRetainsOutput(t *testing.T) {
	buffer, err := NewLimitedBuffer(16)
	if err != nil {
		t.Fatal(err)
	}

	input := []byte("hello bytefence")

	n, err := buffer.Write(input)
	if err != nil {
		t.Fatal(err)
	}

	if n != len(input) {
		t.Fatalf("Write() = %d, want %d", n, len(input))
	}

	result := buffer.Snapshot()

	if !bytes.Equal(result.Data, input) {
		t.Fatalf("data = %q, want %q", result.Data, input)
	}

	if result.TotalBytes != uint64(len(input)) {
		t.Fatalf("total bytes = %d, want %d", result.TotalBytes, len(input))
	}

	if result.Truncated {
		t.Fatal("output should not be truncated")
	}
}

func TestLimitedBufferTruncatesAndContinuesDraining(t *testing.T) {
	buffer, err := NewLimitedBuffer(8)
	if err != nil {
		t.Fatal(err)
	}

	first := []byte("12345678")
	second := []byte("ABCDEFGH")
	third := []byte("more output")

	for _, data := range [][]byte{first, second, third} {
		n, err := buffer.Write(data)

		if err != nil {
			t.Fatalf("Write(): %v", err)
		}

		if n != len(data) {
			t.Fatalf("Write() = %d, want %d", n, len(data))
		}
	}

	result := buffer.Snapshot()

	if string(result.Data) != "12345678" {
		t.Fatalf("retained output = %q", result.Data)
	}

	expectedTotal := len(first) + len(second) + len(third)

	if result.TotalBytes != uint64(expectedTotal) {
		t.Fatalf(
			"total bytes = %d, want %d",
			result.TotalBytes,
			expectedTotal,
		)
	}

	if !result.Truncated {
		t.Fatal("expected output to be marked truncated")
	}

	if buffer.Len() != 8 {
		t.Fatalf("retained length = %d, want 8", buffer.Len())
	}
}

func TestLimitedBufferExactLimitIsNotTruncated(t *testing.T) {
	buffer, err := NewLimitedBuffer(4)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := buffer.Write([]byte("1234")); err != nil {
		t.Fatal(err)
	}

	result := buffer.Snapshot()

	if result.Truncated {
		t.Fatal("exact-limit output must not be marked truncated")
	}

	if len(result.Data) != 4 {
		t.Fatalf("retained length = %d, want 4", len(result.Data))
	}
}

func TestLimitedBufferSnapshotIsIndependent(t *testing.T) {
	buffer, err := NewLimitedBuffer(16)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := buffer.Write([]byte("original")); err != nil {
		t.Fatal(err)
	}

	first := buffer.Snapshot()
	first.Data[0] = 'X'

	second := buffer.Snapshot()

	if string(second.Data) != "original" {
		t.Fatalf("buffer was modified through snapshot: %q", second.Data)
	}
}

func TestLimitedBufferConcurrentWrites(t *testing.T) {
	buffer, err := NewLimitedBuffer(4096)
	if err != nil {
		t.Fatal(err)
	}

	const (
		goroutines    = 32
		writesEach    = 100
		bytesPerWrite = 16
	)

	data := bytes.Repeat([]byte("x"), bytesPerWrite)

	var wg sync.WaitGroup

	for i := 0; i < goroutines; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for j := 0; j < writesEach; j++ {
				if _, err := buffer.Write(data); err != nil {
					t.Errorf("Write(): %v", err)
					return
				}
			}
		}()
	}

	wg.Wait()

	result := buffer.Snapshot()

	expectedTotal := goroutines * writesEach * bytesPerWrite

	if result.TotalBytes != uint64(expectedTotal) {
		t.Fatalf(
			"total bytes = %d, want %d",
			result.TotalBytes,
			expectedTotal,
		)
	}

	if len(result.Data) != 4096 {
		t.Fatalf("retained bytes = %d, want 4096", len(result.Data))
	}

	if !result.Truncated {
		t.Fatal("expected concurrent output to be truncated")
	}
}

func TestLimitedBufferZeroLimitDrainsWithoutRetaining(t *testing.T) {
	buffer, err := NewLimitedBuffer(0)
	if err != nil {
		t.Fatal(err)
	}

	n, err := buffer.Write([]byte("discarded"))
	if err != nil {
		t.Fatal(err)
	}

	if n != len("discarded") {
		t.Fatalf("Write() = %d, want %d", n, len("discarded"))
	}

	result := buffer.Snapshot()

	if len(result.Data) != 0 {
		t.Fatalf("retained %d bytes, want 0", len(result.Data))
	}

	if !result.Truncated {
		t.Fatal("expected discarded output to be marked truncated")
	}
}
