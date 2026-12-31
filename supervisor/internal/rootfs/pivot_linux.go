//go:build linux

package rootfs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

const oldRootMountDir = ".bytefence-oldroot"

var (
	ErrExecutionPivoted = errors.New(
		"execution root has already been pivoted",
	)

	ErrExecutionNotMounted = errors.New(
		"execution overlay is not mounted",
	)
)

// PivotRoot changes the process root to the execution's merged OverlayFS.
//
// Preconditions:
//   - The execution overlay must already be mounted.
//   - The caller must be inside the dedicated mount namespace.
//   - Mount propagation must already be recursively private.
//   - The caller must retain CAP_SYS_ADMIN in the user namespace that owns
//     this mount namespace.
//
// On success:
//   - The merged OverlayFS becomes the process root.
//   - The old root is moved to /.bytefence-oldroot.
//   - The old root mount is lazily detached.
//   - The temporary old-root directory is removed.
//
// The overlay remains mounted as the process root until the mount namespace
// terminates. It cannot be unmounted through Execution.Unmount().
func (e *Execution) PivotRoot() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.removed {
		return ErrExecutionRemoved
	}

	if e.pivoted {
		return ErrExecutionPivoted
	}

	if !e.mounted {
		return ErrExecutionNotMounted
	}

	oldRootPath := filepath.Join(
		e.mergedDir,
		oldRootMountDir,
	)

	// Never overwrite an existing directory or symlink.
	if _, err := os.Lstat(oldRootPath); err == nil {
		return fmt.Errorf(
			"old-root mount directory already exists: %s",
			oldRootPath,
		)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf(
			"inspect old-root mount directory: %w",
			err,
		)
	}

	originalWorkingDirectory, err := os.Getwd()
	if err != nil {
		return fmt.Errorf(
			"get original working directory: %w",
			err,
		)
	}

	if err := os.Mkdir(oldRootPath, 0700); err != nil {
		return fmt.Errorf(
			"create old-root mount directory: %w",
			err,
		)
	}

	restoreBeforePivot := func(cause error) error {
		restoreErr := os.Chdir(originalWorkingDirectory)
		removeErr := os.Remove(oldRootPath)

		return errors.Join(
			cause,
			wrapOptionalError(
				"restore original working directory",
				restoreErr,
			),
			wrapOptionalError(
				"remove temporary old-root directory",
				removeErr,
			),
		)
	}

	// Enter the new root mount before invoking pivot_root.
	if err := os.Chdir(e.mergedDir); err != nil {
		return restoreBeforePivot(
			fmt.Errorf("change to new root: %w", err),
		)
	}

	newRoot, err := syscall.BytePtrFromString(".")
	if err != nil {
		return restoreBeforePivot(
			fmt.Errorf("prepare new-root path: %w", err),
		)
	}

	putOld, err := syscall.BytePtrFromString(oldRootMountDir)
	if err != nil {
		return restoreBeforePivot(
			fmt.Errorf("prepare old-root path: %w", err),
		)
	}

	// Go's syscall package does not expose a dedicated pivot_root wrapper.
	_, _, errno := syscall.RawSyscall(
		syscall.SYS_PIVOT_ROOT,
		uintptr(unsafe.Pointer(newRoot)),
		uintptr(unsafe.Pointer(putOld)),
		0,
	)

	runtime.KeepAlive(newRoot)
	runtime.KeepAlive(putOld)

	if errno != 0 {
		return restoreBeforePivot(
			fmt.Errorf("pivot_root syscall: %w", errno),
		)
	}

	// The root mount has now changed. Never attempt ordinary Unmount or
	// Cleanup operations through this Execution handle.
	e.pivoted = true

	// Make the new root the current working directory.
	if err := os.Chdir("/"); err != nil {
		return fmt.Errorf(
			"change working directory after pivot_root: %w",
			err,
		)
	}

	// Detach the old root mount. MNT_DETACH removes it from the namespace
	// immediately and completes cleanup when references are released.
	if err := syscall.Unmount(
		"/"+oldRootMountDir,
		syscall.MNT_DETACH,
	); err != nil {
		return fmt.Errorf(
			"detach old root mount: %w",
			err,
		)
	}

	// Remove the now-detached mount-point directory.
	if err := os.Remove("/" + oldRootMountDir); err != nil {
		return fmt.Errorf(
			"remove old-root mount directory: %w",
			err,
		)
	}

	return nil
}

func wrapOptionalError(operation string, err error) error {
	if err == nil {
		return nil
	}

	return fmt.Errorf("%s: %w", operation, err)
}
