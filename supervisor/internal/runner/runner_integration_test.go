//go:build linux && amd64

package runner

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/phenogrammer/bytefence/supervisor/internal/cgroups"
)

const runnerIntegrationEnv = "BYTEFENCE_RUNNER_INTEGRATION"

func TestRunnerCgroupIntegration(t *testing.T) {
	if os.Getenv(runnerIntegrationEnv) != "1" {
		t.Skip("set BYTEFENCE_RUNNER_INTEGRATION=1 to enable runner integration tests")
	}

	root := os.Getenv("BYTEFENCE_CGROUP_ROOT")
	if root == "" {
		t.Fatal("BYTEFENCE_CGROUP_ROOT is required")
	}

	manager, err := cgroups.NewManager(root)
	if err != nil {
		t.Fatalf("create cgroup manager: %v", err)
	}

	t.Run("bounded output and exit status", func(t *testing.T) {
		group := newRunnerIntegrationCgroup(t, manager, root)
		groupPath := filepath.Join(root, group.ID())

		cfg := DefaultConfig()
		cfg.Timeout = 3 * time.Second
		cfg.OutputLimitPerStream = 128

		// Generate 1 MiB independently on each stream. The runner must
		// keep draining both pipes after retaining only 128 bytes.
		const outputScript = `
import os

for fd, character in ((1, b"O"), (2, b"E")):
    chunk = character * 65536
    for _ in range(16):
        view = memoryview(chunk)
        while view:
            written = os.write(fd, view)
            view = view[written:]

raise SystemExit(7)
`

		cmd := exec.Command(
			"/usr/bin/python3.14",
			"-c",
			outputScript,
		)

		result, err := Run(context.Background(), group, cmd, cfg)
		if err != nil {
			t.Fatalf("Run(): %v", err)
		}

		if result.ExitCode != 7 {
			t.Fatalf("exit code = %d, want 7", result.ExitCode)
		}

		if result.TimedOut || result.Cancelled {
			t.Fatal("execution should finish normally")
		}

		if len(result.Stdout.Data) != 128 ||
			len(result.Stderr.Data) != 128 {
			t.Fatalf(
				"retained stdout/stderr = %d/%d, want 128/128",
				len(result.Stdout.Data),
				len(result.Stderr.Data),
			)
		}

		const expectedTotal = uint64(1 << 20)

		if result.Stdout.TotalBytes != expectedTotal {
			t.Errorf(
				"stdout bytes = %d, want %d",
				result.Stdout.TotalBytes,
				expectedTotal,
			)
		}

		if result.Stderr.TotalBytes != expectedTotal {
			t.Errorf(
				"stderr bytes = %d, want %d",
				result.Stderr.TotalBytes,
				expectedTotal,
			)
		}

		if !result.Stdout.Truncated || !result.Stderr.Truncated {
			t.Fatal("both output streams should be marked truncated")
		}

		assertCgroupRemoved(t, groupPath)
	})

	t.Run("timeout kills process tree", func(t *testing.T) {
		group := newRunnerIntegrationCgroup(t, manager, root)
		groupPath := filepath.Join(root, group.ID())

		cfg := DefaultConfig()
		cfg.Timeout = 250 * time.Millisecond
		cfg.CleanupTimeout = 5 * time.Second

		// The shell creates a child which inherits cgroup membership.
		// Timeout must terminate both the shell and its child.
		cmd := exec.Command(
			"/bin/sh",
			"-c",
			"sleep 30 & wait",
		)

		result, err := Run(context.Background(), group, cmd, cfg)
		if err != nil {
			t.Fatalf("Run(): %v", err)
		}

		if !result.TimedOut {
			t.Fatal("expected execution timeout")
		}

		if result.Cancelled {
			t.Fatal("execution should not be marked cancelled")
		}

		if result.Duration < cfg.Timeout {
			t.Fatalf(
				"duration = %s, shorter than timeout %s",
				result.Duration,
				cfg.Timeout,
			)
		}

		assertCgroupRemoved(t, groupPath)
	})

	t.Run("memory limit detects OOM kill", func(t *testing.T) {
		group := newRunnerIntegrationCgroupWithMemory(
			t,
			manager,
			root,
			64*1024*1024,
		)
		groupPath := filepath.Join(root, group.ID())

		cfg := DefaultConfig()
		cfg.Timeout = 5 * time.Second
		cfg.CleanupTimeout = 5 * time.Second

		allocationScript := `
import sys

print("OOM_TEST_STARTED", flush=True)

data = bytearray(128 * 1024 * 1024)

for offset in range(0, len(data), 4096):
    data[offset] = 1

print("OOM_TEST_COMPLETED", flush=True)
`

		cmd := exec.Command(
			"/usr/bin/python3.14",
			"-c",
			allocationScript,
		)

		result, err := Run(context.Background(), group, cmd, cfg)
		if err != nil {
			t.Fatalf("Run(): %v", err)
		}

		if !result.OOMKilled {
			t.Fatal("expected cgroup memory events to report an OOM kill")
		}

		if result.TimedOut || result.Cancelled {
			t.Fatal("execution should be classified as an OOM kill")
		}

		output := string(result.Stdout.Data)

		if !strings.Contains(output, "OOM_TEST_STARTED") {
			t.Fatalf("OOM test did not start; stdout: %q", output)
		}

		if strings.Contains(output, "OOM_TEST_COMPLETED") {
			t.Fatalf("allocation unexpectedly completed; stdout: %q", output)
		}

		assertCgroupRemoved(t, groupPath)
	})
}

func newRunnerIntegrationCgroup(
	t *testing.T,
	manager *cgroups.Manager,
	root string,
) *cgroups.Cgroup {
	t.Helper()

	return newRunnerIntegrationCgroupWithMemory(
		t,
		manager,
		root,
		256*1024*1024,
	)
}

func newRunnerIntegrationCgroupWithMemory(
	t *testing.T,
	manager *cgroups.Manager,
	root string,
	memoryBytes int64,
) *cgroups.Cgroup {
	t.Helper()

	group, err := manager.Create(cgroups.Limits{
		CPUQuotaMicros:  100000,
		CPUPeriodMicros: 100000,
		MemoryBytes:     memoryBytes,
		MemorySwapBytes: 0,
		PidsMax:         64,
	})
	if err != nil {
		t.Fatalf("create integration cgroup: %v", err)
	}

	path := filepath.Join(root, group.ID())

	t.Cleanup(func() {
		// Run normally removes its cgroup. This fallback handles a test
		// failure before Run is reached or before cleanup completes.
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return
		} else if err != nil {
			t.Errorf("inspect leftover cgroup: %v", err)
			return
		}

		ctx, cancel := context.WithTimeout(
			context.Background(),
			10*time.Second,
		)
		defer cancel()

		if err := group.Destroy(ctx, 10*time.Millisecond); err != nil {
			t.Errorf("destroy leftover cgroup: %v", err)
		}
	})

	return group
}

func assertCgroupRemoved(t *testing.T, path string) {
	t.Helper()

	_, err := os.Stat(path)

	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(
			"execution cgroup still exists at %s; stat error: %v",
			path,
			err,
		)
	}
}
