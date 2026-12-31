//go:build linux

package rootfs

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

const (
	executionIDBytes = 16

	directoryMode      = 0700
	upperDirectoryMode = 0755
)

var (
	ErrExecutionMounted = errors.New("cannot clean up an execution while its overlay is mounted")
	ErrExecutionRemoved = errors.New("execution workspace has already been removed")
)

// Config identifies the immutable base root filesystem and the directory
// where per-execution OverlayFS workspaces will be created.
type Config struct {
	LowerDir      string
	ExecutionsDir string
}

// Manager creates and manages isolated execution workspaces.
//
// The supervisor process should own the executions directory. Each workspace
// is private to the supervisor identity.
type Manager struct {
	lowerDir      string
	executionsDir string
}

// Execution represents one isolated OverlayFS workspace.
//
// Its paths are intentionally private. Callers should use the accessor
// methods rather than modify workspace paths.
type Execution struct {
	id        string
	dir       string
	upperDir  string
	workDir   string
	mergedDir string

	manager *Manager

	mu            sync.Mutex
	mounted       bool
	pivoted       bool
	removed       bool
	runtimeMounts []string
}

// NewManager validates the configured root filesystem and execution directory.
//
// Both directories must already exist. The lower filesystem and execution
// directory must not contain one another.
func NewManager(cfg Config) (*Manager, error) {
	lowerDir, err := existingDirectory(cfg.LowerDir, "lower root filesystem")
	if err != nil {
		return nil, err
	}

	executionsDir, err := existingDirectory(cfg.ExecutionsDir, "executions directory")
	if err != nil {
		return nil, err
	}

	// OverlayFS mount options use commas and colons as separators.
	// Reject these characters so a configured path cannot alter the options.
	if err := validateOverlayPath(lowerDir); err != nil {
		return nil, fmt.Errorf("invalid lower root filesystem path: %w", err)
	}

	if err := validateOverlayPath(executionsDir); err != nil {
		return nil, fmt.Errorf("invalid executions directory path: %w", err)
	}

	// Keep the immutable base and writable execution storage separate.
	if isWithin(lowerDir, executionsDir) || isWithin(executionsDir, lowerDir) {
		return nil, errors.New("lower root filesystem and executions directory must not overlap")
	}

	return &Manager{
		lowerDir:      lowerDir,
		executionsDir: executionsDir,
	}, nil
}

// Create allocates a new workspace with unique upper, work, and merged
// directories.
//
// The directories are created with mode 0700 and are owned by the identity
// running the supervisor.
func (m *Manager) Create() (*Execution, error) {
	for attempt := 0; attempt < 8; attempt++ {
		randomID := make([]byte, executionIDBytes)

		if _, err := rand.Read(randomID); err != nil {
			return nil, fmt.Errorf("generate execution ID: %w", err)
		}

		id := hex.EncodeToString(randomID)
		dir := filepath.Join(m.executionsDir, id)

		err := os.Mkdir(dir, directoryMode)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("create execution directory: %w", err)
		}

		directories := []struct {
			path string
			mode os.FileMode
		}{
			{
				path: filepath.Join(dir, "upper"),
				mode: upperDirectoryMode,
			},
			{
				path: filepath.Join(dir, "work"),
				mode: directoryMode,
			},
			{
				path: filepath.Join(dir, "merged"),
				mode: directoryMode,
			},
		}

		for _, directory := range directories {
			if err := os.Mkdir(directory.path, directory.mode); err != nil {
				_ = os.RemoveAll(dir)
				return nil, fmt.Errorf(
					"create execution workspace directory %q: %w",
					directory.path,
					err,
				)
			}
		}

		execution, err := m.Open(id)
		if err != nil {
			_ = os.RemoveAll(dir)
			return nil, fmt.Errorf("open newly created execution workspace: %w", err)
		}

		return execution, nil
	}

	return nil, errors.New("could not allocate a unique execution ID")
}

// Open reconstructs an Execution handle for an existing workspace.
//
// This is useful when a separate bootstrap process needs to mount a workspace
// created by the supervisor.
func (m *Manager) Open(id string) (*Execution, error) {
	if !validExecutionID(id) {
		return nil, errors.New("invalid execution ID")
	}

	dir := filepath.Join(m.executionsDir, id)

	// The ID format prevents traversal, but retain this check as a defensive
	// invariant if the ID format changes in the future.
	if filepath.Dir(dir) != m.executionsDir {
		return nil, errors.New("execution directory escaped its configured parent")
	}

	for _, path := range []string{
		dir,
		filepath.Join(dir, "upper"),
		filepath.Join(dir, "work"),
		filepath.Join(dir, "merged"),
	} {
		if err := requireRealDirectory(path); err != nil {
			return nil, err
		}
	}

	execution := &Execution{
		id:        id,
		dir:       dir,
		upperDir:  filepath.Join(dir, "upper"),
		workDir:   filepath.Join(dir, "work"),
		mergedDir: filepath.Join(dir, "merged"),
		manager:   m,
	}

	if err := requireSameFilesystem(execution.upperDir, execution.workDir); err != nil {
		return nil, err
	}

	return execution, nil
}

// ID returns the unique execution identifier.
func (e *Execution) ID() string {
	return e.id
}

// Directory returns the workspace directory.
func (e *Execution) Directory() string {
	return e.dir
}

// UpperDir returns the writable OverlayFS upper directory.
func (e *Execution) UpperDir() string {
	return e.upperDir
}

// WorkDir returns the OverlayFS work directory.
func (e *Execution) WorkDir() string {
	return e.workDir
}

// RootDir returns the merged OverlayFS mount point.
func (e *Execution) RootDir() string {
	return e.mergedDir
}

// MakeMountsPrivate makes mount propagation recursively private.
//
// IMPORTANT: Call this only after entering the execution's dedicated mount
// namespace. Calling it in the host mount namespace would alter host mount
// propagation.
func MakeMountsPrivate() error {
	if err := syscall.Mount(
		"",
		"/",
		"",
		syscall.MS_REC|syscall.MS_PRIVATE,
		"",
	); err != nil {
		return fmt.Errorf("make mount propagation private: %w", err)
	}

	return nil
}

// Mount mounts an OverlayFS root filesystem at the execution's merged
// directory.
//
// The caller must already be inside the execution's dedicated mount namespace
// and must have called MakeMountsPrivate.
//
// The lower filesystem remains unchanged. Writes through the merged mount go
// into the workspace's upper directory.
func (e *Execution) Mount() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.removed {
		return ErrExecutionRemoved
	}

	if e.mounted {
		return errors.New("execution overlay is already mounted")
	}

	// Recheck workspace directories before passing them to the kernel.
	for _, path := range []string{
		e.dir,
		e.upperDir,
		e.workDir,
		e.mergedDir,
	} {
		if err := requireRealDirectory(path); err != nil {
			return err
		}
	}

	if err := requireSameFilesystem(e.upperDir, e.workDir); err != nil {
		return err
	}

	// This implementation creates fresh workspaces only. Refuse to reuse
	// directories containing stale data.
	for _, path := range []string{
		e.upperDir,
		e.workDir,
		e.mergedDir,
	} {
		empty, err := directoryIsEmpty(path)
		if err != nil {
			return err
		}
		if !empty {
			return fmt.Errorf("refusing to mount using non-empty workspace directory %q", path)
		}
	}

	options := strings.Join([]string{
		"lowerdir=" + e.manager.lowerDir,
		"upperdir=" + e.upperDir,
		"workdir=" + e.workDir,
		"userxattr",
		"redirect_dir=nofollow",
		"index=off",
		"metacopy=off",
	}, ",")

	flags := uintptr(syscall.MS_NODEV | syscall.MS_NOSUID)

	if err := syscall.Mount(
		"overlay",
		e.mergedDir,
		"overlay",
		flags,
		options,
	); err != nil {
		return fmt.Errorf("mount OverlayFS for execution %s: %w", e.id, err)
	}

	e.mounted = true
	return nil
}

// Unmount detaches the overlay from its merged directory.
//
// This is useful for tests and for failures occurring before pivot_root.
// During a normal sandbox execution, the overlay becomes the sandbox's root
// filesystem and the mount namespace is released when its processes exit.
func (e *Execution) Unmount() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.removed {
		return ErrExecutionRemoved
	}

	if e.pivoted {
		return ErrExecutionPivoted
	}

	if err := e.unmountRuntimeLocked(); err != nil {
		return err
	}

	if !e.mounted {
		return nil
	}

	if err := syscall.Unmount(e.mergedDir, 0); err != nil {
		return fmt.Errorf("unmount OverlayFS for execution %s: %w", e.id, err)
	}

	e.mounted = false
	return nil
}

// Cleanup removes the execution workspace.
//
// The caller MUST first ensure that the execution's cgroup is empty and that
// no process can still access this workspace or its mount namespace.
//
// The cgroup manager and rootfs manager are deliberately separate: the
// supervisor is responsible for enforcing this cleanup ordering.
func (e *Execution) Cleanup() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.removed {
		return nil
	}

	if e.pivoted {
		return ErrExecutionPivoted
	}

	if len(e.runtimeMounts) != 0 {
		return ErrExecutionRuntimeMounted
	}

	if e.mounted {
		return ErrExecutionMounted
	}

	if filepath.Dir(e.dir) != e.manager.executionsDir {
		return errors.New("refusing to remove an execution outside the configured executions directory")
	}

	if err := requireRealDirectory(e.dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			e.removed = true
			return nil
		}
		return err
	}

	if err := os.RemoveAll(e.dir); err != nil {
		return fmt.Errorf("remove execution workspace %s: %w", e.id, err)
	}

	e.removed = true
	return nil
}

func existingDirectory(path, description string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%s path is empty", description)
	}

	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%s path must be absolute: %q", description, path)
	}

	resolved, err := filepath.EvalSymlinks(filepath.Clean(path))
	if err != nil {
		return "", fmt.Errorf("resolve %s path: %w", description, err)
	}

	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return "", fmt.Errorf("make %s path absolute: %w", description, err)
	}

	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("inspect %s: %w", description, err)
	}

	if !info.IsDir() {
		return "", fmt.Errorf("%s is not a directory: %q", description, resolved)
	}

	return filepath.Clean(resolved), nil
}

func validateOverlayPath(path string) error {
	if strings.ContainsAny(path, ",:\\\x00") {
		return fmt.Errorf("path contains a character unsupported by this OverlayFS configuration: %q", path)
	}

	return nil
}

func validExecutionID(id string) bool {
	if len(id) != executionIDBytes*2 {
		return false
	}

	decoded, err := hex.DecodeString(id)
	return err == nil && len(decoded) == executionIDBytes
}

func isWithin(parent, child string) bool {
	relative, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}

	return relative == "." ||
		(relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator)))
}

func requireRealDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect workspace directory %q: %w", path, err)
	}

	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("workspace path must not be a symlink: %q", path)
	}

	if !info.IsDir() {
		return fmt.Errorf("workspace path is not a directory: %q", path)
	}

	return nil
}

func requireSameFilesystem(first, second string) error {
	firstInfo, err := os.Stat(first)
	if err != nil {
		return fmt.Errorf("inspect first OverlayFS directory: %w", err)
	}

	secondInfo, err := os.Stat(second)
	if err != nil {
		return fmt.Errorf("inspect second OverlayFS directory: %w", err)
	}

	firstStat, firstOK := firstInfo.Sys().(*syscall.Stat_t)
	secondStat, secondOK := secondInfo.Sys().(*syscall.Stat_t)

	if !firstOK || !secondOK {
		return errors.New("could not inspect OverlayFS directory filesystem identity")
	}

	if firstStat.Dev != secondStat.Dev {
		return errors.New("OverlayFS upper and work directories must be on the same filesystem")
	}

	return nil
}

func directoryIsEmpty(path string) (bool, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return false, fmt.Errorf("read workspace directory %q: %w", path, err)
	}

	return len(entries) == 0, nil
}
