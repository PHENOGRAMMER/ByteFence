//go:build linux && amd64

package execution

import (
	"bytes"
	"errors"
	"io"
	"syscall"
	"testing"
)

const fGetSeals = 1034

func TestCreateSealedSource(t *testing.T) {
	source := []byte("print('ByteFence source verification')\n")

	file, err := createSealedSource(source)
	if err != nil {
		t.Fatalf("create sealed source: %v", err)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		t.Fatalf("stat source memfd: %v", err)
	}

	if info.Size() != int64(len(source)) {
		t.Fatalf("source size = %d, want %d", info.Size(), len(source))
	}

	offset, err := file.Seek(0, io.SeekCurrent)
	if err != nil {
		t.Fatalf("inspect source position: %v", err)
	}

	if offset != 0 {
		t.Fatalf("initial source position = %d, want 0", offset)
	}

	seals, _, errno := syscall.Syscall(
		syscall.SYS_FCNTL,
		file.Fd(),
		uintptr(fGetSeals),
		0,
	)
	if errno != 0 {
		t.Fatalf("get source seals: %v", errno)
	}

	if got := int(seals) & requiredSourceSeals; got != requiredSourceSeals {
		t.Fatalf(
			"source seals = %#x, required %#x",
			got,
			requiredSourceSeals,
		)
	}

	actual, err := io.ReadAll(file)
	if err != nil {
		t.Fatalf("read source memfd: %v", err)
	}

	if !bytes.Equal(actual, source) {
		t.Fatalf("source content mismatch")
	}

	_, err = file.WriteAt([]byte("X"), 0)
	if !errors.Is(err, syscall.EPERM) {
		t.Fatalf("WriteAt error = %v, want EPERM", err)
	}

	if err := file.Truncate(0); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("Truncate error = %v, want EPERM", err)
	}
}

func TestCreateSealedSourceRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name   string
		source []byte
	}{
		{
			name:   "empty source",
			source: []byte{},
		},
		{
			name:   "source exceeds maximum size",
			source: bytes.Repeat([]byte("a"), maxSourceBytes+1),
		},
		{
			name:   "invalid UTF-8",
			source: []byte{0xff, 0xfe},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			file, err := createSealedSource(test.source)

			if err == nil {
				if file != nil {
					_ = file.Close()
				}
				t.Fatal("expected source validation to fail")
			}

			if file != nil {
				_ = file.Close()
				t.Fatal("expected no file on validation failure")
			}
		})
	}
}

func TestCreateSealedSourceAcceptsMaximumSize(t *testing.T) {
	source := bytes.Repeat([]byte("a"), maxSourceBytes)

	file, err := createSealedSource(source)
	if err != nil {
		t.Fatalf("create maximum-size source: %v", err)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		t.Fatalf("stat maximum-size source: %v", err)
	}

	if info.Size() != maxSourceBytes {
		t.Fatalf(
			"source size = %d, want %d",
			info.Size(),
			maxSourceBytes,
		)
	}
}

func TestValidateSealedSource(t *testing.T) {
	source := []byte("print('ByteFence')\n")

	file, err := createSealedSource(source)
	if err != nil {
		t.Fatalf("create sealed source: %v", err)
	}
	defer file.Close()

	if _, err := file.Seek(5, io.SeekStart); err != nil {
		t.Fatalf("change source position: %v", err)
	}

	if err := ValidateSealedSource(file); err != nil {
		t.Fatalf("validate sealed source: %v", err)
	}

	offset, err := file.Seek(0, io.SeekCurrent)
	if err != nil {
		t.Fatalf("inspect source position: %v", err)
	}

	if offset != 0 {
		t.Fatalf("source position = %d, want 0", offset)
	}
}
