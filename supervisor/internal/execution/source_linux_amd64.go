//go:build linux && amd64

package execution

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"syscall"
	"unicode/utf8"
	"unsafe"
)

const (
	maxSourceBytes = 400_000

	sysMemfdCreate    = 319 // Linux amd64 syscall number.
	memfdCloexec      = 0x0001
	memfdAllowSealing = 0x0002

	fAddSeals        = 1033
	fGetSealsCommand = 1034

	fSealSeal   = 0x0001
	fSealShrink = 0x0002
	fSealGrow   = 0x0004
	fSealWrite  = 0x0008
)

const requiredSourceSeals = fSealSeal |
	fSealShrink |
	fSealGrow |
	fSealWrite

// createSealedSource creates an anonymous, memory-backed file containing
// submitted Python source.
//
// The returned file is positioned at offset zero and cannot be modified,
// resized, or further unsealed.
//
// The caller owns the returned descriptor and must close it.
func createSealedSource(source []byte) (*os.File, error) {
	if len(source) == 0 {
		return nil, errors.New("source cannot be empty")
	}

	if len(source) > maxSourceBytes {
		return nil, fmt.Errorf(
			"source exceeds maximum size of %d bytes",
			maxSourceBytes,
		)
	}

	if !utf8.Valid(source) {
		return nil, errors.New("source must contain valid UTF-8")
	}

	name, err := syscall.BytePtrFromString("bytefence-source")
	if err != nil {
		return nil, fmt.Errorf("create memfd name: %w", err)
	}

	fd, _, errno := syscall.Syscall(
		sysMemfdCreate,
		uintptr(unsafe.Pointer(name)),
		uintptr(memfdCloexec|memfdAllowSealing),
		0,
	)

	runtime.KeepAlive(name)

	if errno != 0 {
		return nil, fmt.Errorf("create sealed source memfd: %w", errno)
	}

	file := os.NewFile(fd, "bytefence-source")
	if file == nil {
		_ = syscall.Close(int(fd))
		return nil, errors.New("wrap source memfd")
	}

	closeOnError := func(err error) (*os.File, error) {
		_ = file.Close()
		return nil, err
	}

	written, err := io.Copy(file, &byteReader{data: source})
	if err != nil {
		return closeOnError(
			fmt.Errorf("write source memfd: %w", err),
		)
	}

	if written != int64(len(source)) {
		return closeOnError(
			io.ErrShortWrite,
		)
	}

	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return closeOnError(
			fmt.Errorf("rewind source memfd: %w", err),
		)
	}

	_, _, errno = syscall.Syscall(
		syscall.SYS_FCNTL,
		file.Fd(),
		uintptr(fAddSeals),
		uintptr(requiredSourceSeals),
	)

	if errno != 0 {
		return closeOnError(
			fmt.Errorf("seal submitted source: %w", errno),
		)
	}

	return file, nil
}

// CreateSealedSource creates an immutable memfd containing
// submitted Python source.
//
// The returned descriptor is positioned at offset zero.
// The caller owns the descriptor and must close it.
func CreateSealedSource(source []byte) (*os.File, error) {
	return createSealedSource(source)
}

// ValidateSealedSource verifies that a source descriptor references
// a regular file with all required memfd seals.
//
// It also resets the descriptor position to the beginning so that
// the execution bootstrap reads the complete source.
func ValidateSealedSource(file *os.File) error {
	if file == nil {
		return errors.New("source descriptor cannot be nil")
	}

	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("inspect source descriptor: %w", err)
	}

	if !info.Mode().IsRegular() {
		return errors.New("source descriptor must reference a regular memfd")
	}

	if info.Size() <= 0 || info.Size() > maxSourceBytes {
		return fmt.Errorf(
			"source size must be between 1 and %d bytes",
			maxSourceBytes,
		)
	}

	seals, _, errno := syscall.Syscall(
		syscall.SYS_FCNTL,
		file.Fd(),
		uintptr(fGetSealsCommand),
		0,
	)

	if errno != 0 {
		return fmt.Errorf(
			"source descriptor is not a sealed memfd: %w",
			errno,
		)
	}

	if int(seals)&requiredSourceSeals != requiredSourceSeals {
		return fmt.Errorf(
			"source descriptor is missing required seals: got %#x, required %#x",
			seals,
			requiredSourceSeals,
		)
	}

	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind sealed source: %w", err)
	}

	return nil
}

// byteReader exposes a byte slice through io.Reader without making
// another copy of the submitted source.
type byteReader struct {
	data []byte
}

func (r *byteReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}

	n := copy(p, r.data)
	r.data = r.data[n:]

	return n, nil
}
