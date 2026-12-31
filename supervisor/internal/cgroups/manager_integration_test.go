package cgroups

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const integrationRootEnv = "BYTEFENCE_CGROUP_ROOT"
const integrationHelperEnv = "BYTEFENCE_CGROUP_HELPER"

// TestCgroupIntegrationHelper is a trusted child process used by
// TestCgroupIntegration. It blocks on stdin until it is terminated.
func TestCgroupIntegrationHelper(t *testing.T) {
	if os.Getenv(integrationHelperEnv) != "1" {
		return
	}

	_, _ = io.Copy(io.Discard, os.Stdin)
}

// TestCgroupIntegration tests the manager against a real cgroup v2 hierarchy.
//
// This test is opt-in and requires root privileges:
//
// BYTEFENCE_CGROUP_ROOT=/sys/fs/cgroup/bytefence
func TestCgroupIntegration(t *testing.T) {
	root := os.Getenv(integrationRootEnv)

	if root == "" {
		t.Skip("set BYTEFENCE_CGROUP_ROOT to enable the real cgroup integration test")
	}

	if os.Geteuid() != 0 {
		t.Fatal("real cgroup integration test requires root privileges")
	}

	manager, err := NewManager(root)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	limits := Limits{
		CPUQuotaMicros:  20000,
		CPUPeriodMicros: 100000,
		MemoryBytes:     64 * 1024 * 1024,
		MemorySwapBytes: 0,
		PidsMax:         32,
	}

	group, err := manager.Create(limits)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	t.Logf("Created cgroup: %s", group.ID())

	childStarted := false
	childAttached := false
	childWaited := false
	cleanupComplete := false

	var command *exec.Cmd
	var childInput io.WriteCloser

	defer func() {
		if cleanupComplete {
			return
		}

		// Do not leave a helper process behind if a test assertion fails.
		if childStarted && !childWaited {
			if childAttached {
				_ = group.Kill()
			} else if command.Process != nil {
				_ = command.Process.Kill()
			}

			_ = command.Wait()
		}

		if childInput != nil {
			_ = childInput.Close()
		}

		// Remove the cgroup if it was created successfully.
		ctx, cancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)
		defer cancel()

		_ = group.Kill()

		if err := group.WaitEmpty(ctx, 10*time.Millisecond); err == nil {
			_ = group.Remove(ctx, 10*time.Millisecond)
		}
	}()

	// Verify the kernel accepted all resource limits.
	expectedControls := map[string]string{
		"cpu.max":          "20000 100000",
		"memory.max":       "67108864",
		"memory.swap.max":  "0",
		"memory.oom.group": "1",
		"pids.max":         "32",
	}

	for name, expected := range expectedControls {
		path := filepath.Join(group.path, name)

		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("Reading %s failed: %v", name, err)
		}

		actual := strings.TrimSpace(string(data))

		if actual != expected {
			t.Fatalf(
				"%s: expected %q, got %q",
				name,
				expected,
				actual,
			)
		}

		t.Logf("%s = %s", name, actual)
	}

	// Start a trusted helper process that blocks on stdin.
	command = exec.Command(
		os.Args[0],
		"-test.run=^TestCgroupIntegrationHelper$",
	)

	command.Env = append(
		os.Environ(),
		integrationHelperEnv+"=1",
	)

	childInput, err = command.StdinPipe()
	if err != nil {
		t.Fatalf("Creating helper stdin failed: %v", err)
	}

	// The process is created directly inside its target cgroup.
	// No post-start process migration is required.
	if err := group.Start(command); err != nil {
		t.Fatalf("Starting helper inside cgroup failed: %v", err)
	}

	childStarted = true
	childAttached = true

	t.Logf(
		"Started trusted helper atomically inside cgroup: PID %d",
		command.Process.Pid,
	)

	t.Logf("Started trusted helper: PID %d", command.Process.Pid)

	// The helper is blocked and has not run any untrusted workload.
	// Place it into its resource-controlled cgroup.
	if err := group.AttachPausedProcess(command.Process.Pid); err != nil {
		t.Fatalf("Attaching helper to cgroup failed: %v", err)
	}

	childAttached = true

	// Verify actual kernel membership.
	membership, err := os.ReadFile(
		filepath.Join(
			"/proc",
			strings.TrimSpace(
				strings.TrimSpace(
					strings.TrimSpace(
						strconvPID(command.Process.Pid),
					),
				),
			),
			"cgroup",
		),
	)
	if err != nil {
		t.Fatalf("Reading process cgroup membership failed: %v", err)
	}

	if !strings.Contains(string(membership), group.ID()) {
		t.Fatalf(
			"Process is not in expected cgroup %q: %s",
			group.ID(),
			membership,
		)
	}

	t.Log("Process membership verified through /proc/PID/cgroup")

	// Terminate the entire workload using cgroup.kill.
	if err := group.Kill(); err != nil {
		t.Fatalf("Cgroup kill failed: %v", err)
	}

	waitErr := command.Wait()
	childWaited = true

	if waitErr == nil {
		t.Fatal("Expected the helper to be terminated by SIGKILL")
	}

	var exitError *exec.ExitError
	if !errors.As(waitErr, &exitError) {
		t.Fatalf("Unexpected helper wait error: %v", waitErr)
	}

	t.Logf("Helper terminated: %v", waitErr)

	// Confirm the group becomes empty.
	ctx, cancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)
	defer cancel()

	if err := group.WaitEmpty(ctx, 10*time.Millisecond); err != nil {
		t.Fatalf("Cgroup did not become empty: %v", err)
	}

	t.Log("Cgroup reports populated 0")

	// Remove the empty cgroup.
	if err := group.Remove(ctx, 10*time.Millisecond); err != nil {
		t.Fatalf("Removing cgroup failed: %v", err)
	}

	cleanupComplete = true

	if _, err := os.Stat(group.path); !os.IsNotExist(err) {
		t.Fatalf("Expected cgroup directory to be removed, got: %v", err)
	}

	t.Log("Cgroup directory removed successfully")
	t.Log("REAL CGROUP INTEGRATION TEST: PASSED")
}

// strconvPID converts a process ID to its decimal representation.
func strconvPID(pid int) string {
	return fmt.Sprintf("%d", pid)
}
