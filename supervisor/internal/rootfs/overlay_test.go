package rootfs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func newTestManager(t *testing.T) *Manager {
	t.Helper()

	base := t.TempDir()
	lower := filepath.Join(base, "lower")
	executions := filepath.Join(base, "executions")

	if err := os.Mkdir(lower, 0700); err != nil {
		t.Fatal(err)
	}

	if err := os.Mkdir(executions, 0700); err != nil {
		t.Fatal(err)
	}

	manager, err := NewManager(Config{
		LowerDir:      lower,
		ExecutionsDir: executions,
	})
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}

	return manager
}

func TestNewManagerRejectsRelativePaths(t *testing.T) {
	_, err := NewManager(Config{
		LowerDir:      "relative/lower",
		ExecutionsDir: "relative/executions",
	})

	if err == nil {
		t.Fatal("expected relative path to be rejected")
	}
}

func TestNewManagerRejectsMissingDirectories(t *testing.T) {
	base := t.TempDir()

	_, err := NewManager(Config{
		LowerDir:      filepath.Join(base, "missing-lower"),
		ExecutionsDir: filepath.Join(base, "missing-executions"),
	})

	if err == nil {
		t.Fatal("expected missing directories to be rejected")
	}
}

func TestNewManagerRejectsOverlappingDirectories(t *testing.T) {
	base := t.TempDir()
	lower := filepath.Join(base, "lower")
	executions := filepath.Join(lower, "executions")

	if err := os.Mkdir(lower, 0700); err != nil {
		t.Fatal(err)
	}

	if err := os.Mkdir(executions, 0700); err != nil {
		t.Fatal(err)
	}

	_, err := NewManager(Config{
		LowerDir:      lower,
		ExecutionsDir: executions,
	})

	if err == nil {
		t.Fatal("expected overlapping directories to be rejected")
	}
}

func TestNewManagerRejectsOverlayOptionCharacters(t *testing.T) {
	base := t.TempDir()
	lower := filepath.Join(base, "lower")
	executions := filepath.Join(base, "executions,bad")

	if err := os.Mkdir(lower, 0700); err != nil {
		t.Fatal(err)
	}

	if err := os.Mkdir(executions, 0700); err != nil {
		t.Fatal(err)
	}

	_, err := NewManager(Config{
		LowerDir:      lower,
		ExecutionsDir: executions,
	})

	if err == nil {
		t.Fatal("expected path containing comma to be rejected")
	}
}

func TestCreateExecutionWorkspace(t *testing.T) {
	manager := newTestManager(t)

	execution, err := manager.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if len(execution.ID()) != 32 {
		t.Fatalf("unexpected execution ID length: %d", len(execution.ID()))
	}

	if strings.ContainsAny(execution.ID(), "/\\") {
		t.Fatalf("execution ID contains a path separator: %q", execution.ID())
	}

	directories := []struct {
		path string
		mode os.FileMode
	}{
		{
			path: execution.Directory(),
			mode: directoryMode,
		},
		{
			path: execution.UpperDir(),
			mode: upperDirectoryMode,
		},
		{
			path: execution.WorkDir(),
			mode: directoryMode,
		},
		{
			path: execution.RootDir(),
			mode: directoryMode,
		},
	}

	for _, directory := range directories {
		info, err := os.Stat(directory.path)
		if err != nil {
			t.Fatalf("Stat(%q) error = %v", directory.path, err)
		}

		if !info.IsDir() {
			t.Fatalf("%q is not a directory", directory.path)
		}

		if got := info.Mode().Perm(); got != directory.mode {
			t.Errorf(
				"%q permissions = %04o, want %04o",
				directory.path,
				got,
				directory.mode,
			)
		}
	}

	if err := execution.Cleanup(); err != nil {
		t.Fatalf("Cleanup() error = %v", err)
	}

	if _, err := os.Stat(execution.Directory()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("workspace still exists or unexpected Stat error: %v", err)
	}
}

func TestCreateGeneratesUniqueIDs(t *testing.T) {
	manager := newTestManager(t)

	first, err := manager.Create()
	if err != nil {
		t.Fatal(err)
	}

	second, err := manager.Create()
	if err != nil {
		t.Fatal(err)
	}

	if first.ID() == second.ID() {
		t.Fatal("two executions received the same ID")
	}

	if err := first.Cleanup(); err != nil {
		t.Fatal(err)
	}

	if err := second.Cleanup(); err != nil {
		t.Fatal(err)
	}
}

func TestOpenRejectsInvalidExecutionID(t *testing.T) {
	manager := newTestManager(t)

	invalidIDs := []string{
		"",
		"123",
		"../../etc/passwd",
		strings.Repeat("z", 32),
	}

	for _, id := range invalidIDs {
		if _, err := manager.Open(id); err == nil {
			t.Errorf("Open(%q) unexpectedly succeeded", id)
		}
	}
}

func TestOpenExistingExecution(t *testing.T) {
	manager := newTestManager(t)

	created, err := manager.Create()
	if err != nil {
		t.Fatal(err)
	}

	opened, err := manager.Open(created.ID())
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}

	if opened.ID() != created.ID() {
		t.Fatalf("opened ID = %q, want %q", opened.ID(), created.ID())
	}

	if err := created.Cleanup(); err != nil {
		t.Fatal(err)
	}
}

func TestCleanupRefusesMountedExecution(t *testing.T) {
	manager := newTestManager(t)

	execution, err := manager.Create()
	if err != nil {
		t.Fatal(err)
	}

	// Simulate the state after a successful mount. This test checks the
	// cleanup guard without requiring mount privileges.
	execution.mounted = true

	err = execution.Cleanup()
	if !errors.Is(err, ErrExecutionMounted) {
		t.Fatalf("Cleanup() error = %v, want %v", err, ErrExecutionMounted)
	}

	execution.mounted = false

	if err := execution.Cleanup(); err != nil {
		t.Fatalf("Cleanup() after unmount error = %v", err)
	}
}

func TestCleanupRefusesRuntimeMount(t *testing.T) {
	manager := newTestManager(t)

	execution, err := manager.Create()
	if err != nil {
		t.Fatal(err)
	}

	execution.runtimeMounts = []string{"/runtime/mount"}

	err = execution.Cleanup()
	if !errors.Is(err, ErrExecutionRuntimeMounted) {
		t.Fatalf("Cleanup() error = %v, want %v", err, ErrExecutionRuntimeMounted)
	}

	execution.runtimeMounts = nil

	if err := execution.Cleanup(); err != nil {
		t.Fatalf("Cleanup() after runtime unmount error: %v", err)
	}
}

func TestCleanupIsIdempotent(t *testing.T) {
	manager := newTestManager(t)

	execution, err := manager.Create()
	if err != nil {
		t.Fatal(err)
	}

	if err := execution.Cleanup(); err != nil {
		t.Fatal(err)
	}

	if err := execution.Cleanup(); err != nil {
		t.Fatalf("second Cleanup() error = %v", err)
	}
}

func TestCreateConcurrentWorkspaces(t *testing.T) {
	manager := newTestManager(t)

	const count = 24

	var waitGroup sync.WaitGroup
	var mutex sync.Mutex

	ids := make(map[string]struct{})
	errorsFound := make([]error, 0)

	for i := 0; i < count; i++ {
		waitGroup.Add(1)

		go func() {
			defer waitGroup.Done()

			execution, err := manager.Create()
			if err != nil {
				mutex.Lock()
				errorsFound = append(errorsFound, err)
				mutex.Unlock()
				return
			}

			mutex.Lock()
			ids[execution.ID()] = struct{}{}
			mutex.Unlock()

			if err := execution.Cleanup(); err != nil {
				mutex.Lock()
				errorsFound = append(errorsFound, err)
				mutex.Unlock()
			}
		}()
	}

	waitGroup.Wait()

	if len(errorsFound) > 0 {
		t.Fatalf("concurrent workspace errors: %v", errorsFound)
	}

	if len(ids) != count {
		t.Fatalf("created %d unique workspaces, want %d", len(ids), count)
	}
}
