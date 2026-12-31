package rootfs

import (
	"errors"
	"testing"
)

func TestPivotRootRequiresMountedExecution(t *testing.T) {
	manager := newTestManager(t)

	execution, err := manager.Create()
	if err != nil {
		t.Fatal(err)
	}

	defer func() {
		if err := execution.Cleanup(); err != nil {
			t.Errorf("Cleanup(): %v", err)
		}
	}()

	err = execution.PivotRoot()

	if !errors.Is(err, ErrExecutionNotMounted) {
		t.Fatalf(
			"PivotRoot() error = %v, want %v",
			err,
			ErrExecutionNotMounted,
		)
	}
}

func TestUnmountRefusesPivotedExecution(t *testing.T) {
	manager := newTestManager(t)

	execution, err := manager.Create()
	if err != nil {
		t.Fatal(err)
	}

	execution.mounted = true
	execution.pivoted = true

	err = execution.Unmount()

	if !errors.Is(err, ErrExecutionPivoted) {
		t.Fatalf(
			"Unmount() error = %v, want %v",
			err,
			ErrExecutionPivoted,
		)
	}

	// Restore test state so the temporary workspace can be cleaned up.
	execution.mounted = false
	execution.pivoted = false

	if err := execution.Cleanup(); err != nil {
		t.Fatal(err)
	}
}

func TestCleanupRefusesPivotedExecution(t *testing.T) {
	manager := newTestManager(t)

	execution, err := manager.Create()
	if err != nil {
		t.Fatal(err)
	}

	execution.pivoted = true

	err = execution.Cleanup()

	if !errors.Is(err, ErrExecutionPivoted) {
		t.Fatalf(
			"Cleanup() error = %v, want %v",
			err,
			ErrExecutionPivoted,
		)
	}

	execution.pivoted = false

	if err := execution.Cleanup(); err != nil {
		t.Fatal(err)
	}
}
