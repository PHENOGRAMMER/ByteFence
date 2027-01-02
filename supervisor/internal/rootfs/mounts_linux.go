//go:build linux

package rootfs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	minRuntimeMountSize   = 4 * 1024
	maxRuntimeMountSize   = 1 << 30
	minRuntimeMountInodes = 16
	maxRuntimeMountInodes = 1 << 20

	defaultDevSize      = 8 << 20
	defaultTmpSize      = 32 << 20
	defaultWorkSize     = 64 << 20
	defaultRunSize      = 16 << 20
	defaultDevShmSize   = 16 << 20
	defaultDevInodes    = 256
	defaultTmpInodes    = 4096
	defaultWorkInodes   = 8192
	defaultRunInodes    = 1024
	defaultDevShmInodes = 1024

	defaultWorkUID = 65534
	defaultWorkGID = 65534
)

var (
	ErrExecutionRuntimeMounted = errors.New(
		"execution runtime mounts are still active",
	)

	ErrExecutionRuntimeAlreadyMounted = errors.New(
		"execution runtime mounts are already active",
	)
)

// RuntimeMountConfig controls the isolated writable runtime filesystems.
//
// WorkUID and WorkGID identify the unprivileged execution identity inside
// the user namespace. The default is the conventional nobody:nogroup ID.
type RuntimeMountConfig struct {
	DevSizeBytes    uint64
	TmpSizeBytes    uint64
	WorkSizeBytes   uint64
	RunSizeBytes    uint64
	DevShmSizeBytes uint64
	DevInodes       uint64
	TmpInodes       uint64
	WorkInodes      uint64
	RunInodes       uint64
	DevShmInodes    uint64

	WorkUID uint32
	WorkGID uint32
}

// DefaultRuntimeMountConfig returns conservative runtime mount limits.
func DefaultRuntimeMountConfig() RuntimeMountConfig {
	return RuntimeMountConfig{
		DevSizeBytes:    defaultDevSize,
		TmpSizeBytes:    defaultTmpSize,
		WorkSizeBytes:   defaultWorkSize,
		RunSizeBytes:    defaultRunSize,
		DevShmSizeBytes: defaultDevShmSize,
		DevInodes:       defaultDevInodes,
		TmpInodes:       defaultTmpInodes,
		WorkInodes:      defaultWorkInodes,
		RunInodes:       defaultRunInodes,
		DevShmInodes:    defaultDevShmInodes,

		WorkUID: defaultWorkUID,
		WorkGID: defaultWorkGID,
	}
}

func (c RuntimeMountConfig) validate() error {
	sizes := []struct {
		name  string
		value uint64
	}{
		{"dev", c.DevSizeBytes},
		{"tmp", c.TmpSizeBytes},
		{"work", c.WorkSizeBytes},
		{"run", c.RunSizeBytes},
		{"dev/shm", c.DevShmSizeBytes},
	}

	for _, size := range sizes {
		if size.value < minRuntimeMountSize {
			return fmt.Errorf(
				"%s tmpfs size must be at least %d bytes",
				size.name,
				minRuntimeMountSize,
			)
		}

		if size.value > maxRuntimeMountSize {
			return fmt.Errorf(
				"%s tmpfs size exceeds the %d-byte limit",
				size.name,
				maxRuntimeMountSize,
			)
		}
	}

	inodeLimits := []struct {
		name  string
		value uint64
	}{
		{"dev", c.DevInodes},
		{"tmp", c.TmpInodes},
		{"work", c.WorkInodes},
		{"run", c.RunInodes},
		{"dev/shm", c.DevShmInodes},
	}

	for _, limit := range inodeLimits {
		if limit.value < minRuntimeMountInodes {
			return fmt.Errorf(
				"%s tmpfs inode limit must be at least %d",
				limit.name,
				minRuntimeMountInodes,
			)
		}

		if limit.value > maxRuntimeMountInodes {
			return fmt.Errorf(
				"%s tmpfs inode limit exceeds the %d limit",
				limit.name,
				maxRuntimeMountInodes,
			)
		}
	}

	// The current subordinate mapping covers namespace IDs 0 through 65535.
	if c.WorkUID == 0 || c.WorkUID > 65535 {
		return errors.New("work UID must be between 1 and 65535")
	}

	if c.WorkGID == 0 || c.WorkGID > 65535 {
		return errors.New("work GID must be between 1 and 65535")
	}

	return nil
}

// MountRuntime prepares the execution's private runtime filesystems.
//
// The caller must:
//   - Be inside the execution's private mount namespace.
//   - Be PID 1 in the execution's PID namespace.
//   - Have successfully mounted the execution's OverlayFS root.
//   - Have made mount propagation recursively private.
//   - Retain CAP_SYS_ADMIN in the user namespace that owns the mount namespace.
//
// The method must be called before PivotRoot.
//
// The /dev tmpfs intentionally does not have MS_NODEV: it contains only four
// explicitly bind-mounted device nodes. The bind mounts receive nosuid/noexec.
func (e *Execution) MountRuntime(cfg RuntimeMountConfig) error {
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

	if len(e.runtimeMounts) != 0 {
		return ErrExecutionRuntimeAlreadyMounted
	}

	if os.Getpid() != 1 {
		return fmt.Errorf(
			"runtime mounts must be prepared by PID 1 of the execution PID namespace; current PID=%d",
			os.Getpid(),
		)
	}

	if err := cfg.validate(); err != nil {
		return fmt.Errorf("invalid runtime mount configuration: %w", err)
	}

	// Validate all mountpoint paths before installing any mounts.
	devPath, err := ensureRelativeDirectory(e.mergedDir, "dev", 0755)
	if err != nil {
		return fmt.Errorf("prepare /dev mountpoint: %w", err)
	}

	procPath, err := ensureRelativeDirectory(e.mergedDir, "proc", 0755)
	if err != nil {
		return fmt.Errorf("prepare /proc mountpoint: %w", err)
	}

	tmpPath, err := ensureRelativeDirectory(e.mergedDir, "tmp", 01777)
	if err != nil {
		return fmt.Errorf("prepare /tmp mountpoint: %w", err)
	}

	workPath, err := ensureRelativeDirectory(e.mergedDir, "work", 0700)
	if err != nil {
		return fmt.Errorf("prepare /work mountpoint: %w", err)
	}

	runPath, err := ensureRelativeDirectory(e.mergedDir, "run", 0755)
	if err != nil {
		return fmt.Errorf("prepare /run mountpoint: %w", err)
	}

	rollback := func(cause error) error {
		return errors.Join(cause, e.unmountRuntimeLocked())
	}

	// /dev is a private tmpfs. Do not use MS_NODEV because the selected
	// device nodes must remain usable.
	if err := e.mountTmpfsLocked(
		devPath,
		cfg.DevSizeBytes,
		cfg.DevInodes,
		0755,
		syscall.MS_NOSUID|syscall.MS_NOEXEC,
	); err != nil {
		return rollback(fmt.Errorf("mount private /dev: %w", err))
	}

	// The new /dev tmpfs hides all device nodes from the lower rootfs.
	// Only these four trusted host devices will be mounted into it.
	for _, name := range []string{
		"null",
		"zero",
		"random",
		"urandom",
	} {
		if err := e.bindDeviceLocked(name); err != nil {
			return rollback(fmt.Errorf("prepare /dev/%s: %w", name, err))
		}
	}

	// These links resolve inside the sandbox after PivotRoot.
	for _, link := range []struct {
		name   string
		target string
	}{
		{"fd", "/proc/self/fd"},
		{"stdin", "/proc/self/fd/0"},
		{"stdout", "/proc/self/fd/1"},
		{"stderr", "/proc/self/fd/2"},
	} {
		path := filepath.Join(devPath, link.name)

		if err := createRuntimeSymlink(path, link.target); err != nil {
			return rollback(fmt.Errorf("create /dev/%s: %w", link.name, err))
		}
	}

	// Mount procfs only after entering the new PID namespace.
	// Mount options are deliberately restrictive.
	procFlags := uintptr(
		syscall.MS_NOSUID |
			syscall.MS_NODEV |
			syscall.MS_NOEXEC |
			syscall.MS_RDONLY,
	)

	if err := syscall.Mount(
		"proc",
		procPath,
		"proc",
		procFlags,
		"hidepid=2",
	); err != nil {
		return rollback(fmt.Errorf("mount PID-scoped /proc: %w", err))
	}

	e.runtimeMounts = append(e.runtimeMounts, procPath)

	tmpFlags := uintptr(
		syscall.MS_NOSUID |
			syscall.MS_NODEV |
			syscall.MS_NOEXEC,
	)

	if err := e.mountTmpfsLocked(
		tmpPath,
		cfg.TmpSizeBytes,
		cfg.TmpInodes,
		01777,
		tmpFlags,
	); err != nil {
		return rollback(fmt.Errorf("mount isolated /tmp: %w", err))
	}

	if err := e.mountTmpfsLocked(
		workPath,
		cfg.WorkSizeBytes,
		cfg.WorkInodes,
		0700,
		tmpFlags,
	); err != nil {
		return rollback(fmt.Errorf("mount isolated /work: %w", err))
	}

	// Give the unprivileged execution identity ownership of /work.
	if err := syscall.Chown(
		workPath,
		int(cfg.WorkUID),
		int(cfg.WorkGID),
	); err != nil {
		return rollback(fmt.Errorf("set /work ownership: %w", err))
	}

	if err := e.mountTmpfsLocked(
		runPath,
		cfg.RunSizeBytes,
		cfg.RunInodes,
		0755,
		tmpFlags,
	); err != nil {
		return rollback(fmt.Errorf("mount isolated /run: %w", err))
	}

	// /dev/shm is created inside the new private /dev tmpfs.
	shmPath, err := ensureRelativeDirectory(
		e.mergedDir,
		filepath.Join("dev", "shm"),
		01777,
	)
	if err != nil {
		return rollback(fmt.Errorf("prepare /dev/shm: %w", err))
	}

	if err := e.mountTmpfsLocked(
		shmPath,
		cfg.DevShmSizeBytes,
		cfg.DevShmInodes,
		01777,
		tmpFlags,
	); err != nil {
		return rollback(fmt.Errorf("mount isolated /dev/shm: %w", err))
	}

	return nil
}

// UnmountRuntime removes runtime mounts in reverse installation order.
//
// It must be called before PivotRoot. After PivotRoot, the runtime mounts
// belong to the new root and disappear when the mount namespace terminates.
func (e *Execution) UnmountRuntime() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.removed {
		return ErrExecutionRemoved
	}

	if e.pivoted {
		return ErrExecutionPivoted
	}

	return e.unmountRuntimeLocked()
}

func (e *Execution) mountTmpfsLocked(
	target string,
	size uint64,
	inodes uint64,
	mode uint32,
	flags uintptr,
) error {
	options := fmt.Sprintf(
		"size=%d,nr_inodes=%d,mode=%04o",
		size,
		inodes,
		mode,
	)

	if err := syscall.Mount(
		"tmpfs",
		target,
		"tmpfs",
		flags,
		options,
	); err != nil {
		return err
	}

	e.runtimeMounts = append(e.runtimeMounts, target)
	return nil
}

func (e *Execution) bindDeviceLocked(name string) error {
	source := filepath.Join("/dev", name)
	target := filepath.Join(e.mergedDir, "dev", name)

	sourceInfo, err := os.Stat(source)
	if err != nil {
		return fmt.Errorf("inspect trusted device source %q: %w", source, err)
	}

	if sourceInfo.Mode()&os.ModeDevice == 0 ||
		sourceInfo.Mode()&os.ModeCharDevice == 0 {
		return fmt.Errorf("trusted device source is not a character device: %s", source)
	}

	// tmpfs does not support mknod in our unprivileged namespace.
	// Create a regular placeholder and bind the trusted device over it.
	file, err := os.OpenFile(
		target,
		os.O_CREATE|os.O_EXCL|os.O_WRONLY,
		0600,
	)
	if err != nil {
		return fmt.Errorf("create device mountpoint: %w", err)
	}

	if err := file.Close(); err != nil {
		return fmt.Errorf("close device mountpoint: %w", err)
	}

	if err := syscall.Mount(
		source,
		target,
		"",
		syscall.MS_BIND,
		"",
	); err != nil {
		return fmt.Errorf("bind trusted device: %w", err)
	}

	// Track immediately so a failed remount is still rolled back.
	e.runtimeMounts = append(e.runtimeMounts, target)

	// Bind mounts initially inherit the source mount's options.
	// Apply restrictive per-mount flags without disabling device access.
	if err := syscall.Mount(
		"",
		target,
		"",
		syscall.MS_BIND|
			syscall.MS_REMOUNT|
			syscall.MS_NOSUID|
			syscall.MS_NOEXEC,
		"",
	); err != nil {
		return fmt.Errorf("restrict device bind mount: %w", err)
	}

	return nil
}

func (e *Execution) unmountRuntimeLocked() error {
	if len(e.runtimeMounts) == 0 {
		return nil
	}

	failed := make(map[int]bool)
	var failures []error

	for index := len(e.runtimeMounts) - 1; index >= 0; index-- {
		target := e.runtimeMounts[index]

		err := syscall.Unmount(target, 0)
		if err == nil ||
			errors.Is(err, syscall.EINVAL) ||
			errors.Is(err, syscall.ENOENT) {
			continue
		}

		failed[index] = true
		failures = append(
			failures,
			fmt.Errorf("unmount runtime path %s: %w", target, err),
		)
	}

	if len(failed) == 0 {
		e.runtimeMounts = nil
		return nil
	}

	remaining := make([]string, 0, len(failed))

	for index, target := range e.runtimeMounts {
		if failed[index] {
			remaining = append(remaining, target)
		}
	}

	e.runtimeMounts = remaining

	return errors.Join(failures...)
}

func ensureRelativeDirectory(
	root string,
	relative string,
	mode uint32,
) (string, error) {
	if filepath.IsAbs(relative) {
		return "", fmt.Errorf("mountpoint path must be relative: %q", relative)
	}

	clean := filepath.Clean(relative)

	if clean == "." ||
		clean == ".." ||
		strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("invalid mountpoint path: %q", relative)
	}

	rootInfo, err := os.Lstat(root)
	if err != nil {
		return "", fmt.Errorf("inspect mount root: %w", err)
	}

	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return "", fmt.Errorf("mount root must be a real directory: %s", root)
	}

	current := root

	for _, component := range strings.Split(clean, string(os.PathSeparator)) {
		if component == "" || component == "." || component == ".." {
			return "", fmt.Errorf("invalid mountpoint component: %q", component)
		}

		current = filepath.Join(current, component)

		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			if err := os.Mkdir(current, os.FileMode(mode)); err != nil &&
				!errors.Is(err, os.ErrExist) {
				return "", fmt.Errorf("create mountpoint %s: %w", current, err)
			}

			info, err = os.Lstat(current)
		}

		if err != nil {
			return "", fmt.Errorf("inspect mountpoint %s: %w", current, err)
		}

		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("mountpoint component must not be a symlink: %s", current)
		}

		if !info.IsDir() {
			return "", fmt.Errorf("mountpoint component is not a directory: %s", current)
		}
	}

	return current, nil
}

func createRuntimeSymlink(path, target string) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("symlink path already exists: %s", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	return os.Symlink(target, path)
}
