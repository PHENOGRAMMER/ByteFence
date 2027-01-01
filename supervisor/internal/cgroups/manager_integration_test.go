package cgroups

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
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
	t.Run("pids.max rejects excess processes", func(t *testing.T) {
		testPidsLimitEnforcement(t, manager)
	})
	t.Run("cpu.max throttles CPU-bound process", func(t *testing.T) {
		testCPUQuotaEnforcement(t, manager)
	})
}

// strconvPID converts a process ID to its decimal representation.
func strconvPID(pid int) string {
	return fmt.Sprintf("%d", pid)
}

func testPidsLimitEnforcement(
	t *testing.T,
	manager *Manager,
) {
	t.Helper()

	const pidLimit = 32

	group, err := manager.Create(Limits{
		CPUQuotaMicros:  100000,
		CPUPeriodMicros: 100000,
		MemoryBytes:     256 * 1024 * 1024,
		MemorySwapBytes: 0,
		PidsMax:         pidLimit,
	})
	if err != nil {
		t.Fatalf("create PID-limit cgroup: %v", err)
	}

	var commands []*exec.Cmd

	defer func() {
		ctx, cancel := context.WithTimeout(
			context.Background(),
			10*time.Second,
		)
		defer cancel()

		if !group.IsRemoved() {
			if err := group.Destroy(ctx, 10*time.Millisecond); err != nil {
				t.Errorf("destroy PID-limit cgroup: %v", err)
			}
		}

		for _, cmd := range commands {
			if err := cmd.Wait(); err != nil {
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) {
					t.Errorf("reap helper process: %v", err)
				}
			}
		}
	}()

	limitData, err := os.ReadFile(
		filepath.Join(group.path, "pids.max"),
	)
	if err != nil {
		t.Fatalf("read pids.max: %v", err)
	}

	if strings.TrimSpace(string(limitData)) != "32" {
		t.Fatalf("pids.max = %q, want 32", limitData)
	}

	// Start 32 trusted processes atomically inside the target cgroup.
	for i := 0; i < pidLimit; i++ {
		cmd := exec.Command("/bin/sleep", "30")

		if err := group.Start(cmd); err != nil {
			t.Fatalf(
				"start process %d before reaching PID limit: %v",
				i+1,
				err,
			)
		}

		commands = append(commands, cmd)
	}

	currentData, err := os.ReadFile(
		filepath.Join(group.path, "pids.current"),
	)
	if err != nil {
		t.Fatalf("read pids.current: %v", err)
	}

	current, err := strconv.Atoi(strings.TrimSpace(string(currentData)))
	if err != nil {
		t.Fatalf("parse pids.current: %v", err)
	}

	if current != pidLimit {
		t.Fatalf("pids.current = %d, want %d", current, pidLimit)
	}

	t.Logf("Reached pids.max: %d/%d", current, pidLimit)

	// The 33rd process must be rejected by the kernel.
	excess := exec.Command("/bin/sleep", "30")

	err = group.Start(excess)

	if err == nil {
		commands = append(commands, excess)
		t.Fatal("kernel allowed a process beyond pids.max")
	}

	if !errors.Is(err, syscall.EAGAIN) {
		t.Fatalf(
			"excess process error = %v, want EAGAIN",
			err,
		)
	}

	// Verify the kernel's pids.events counter recorded the rejection.
	eventData, err := os.ReadFile(
		filepath.Join(group.path, "pids.events"),
	)
	if err != nil {
		t.Fatalf("read pids.events: %v", err)
	}

	var (
		maxEvents uint64
		found     bool
	)

	for _, line := range strings.Split(string(eventData), "\n") {
		fields := strings.Fields(line)

		if len(fields) != 2 || fields[0] != "max" {
			continue
		}

		maxEvents, err = strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			t.Fatalf("parse pids.events: %v", err)
		}

		found = true
		break
	}

	if !found || maxEvents == 0 {
		t.Fatalf("pids.events did not record the rejection: %q", eventData)
	}

	t.Logf("pids.events max = %d", maxEvents)
	t.Log("REAL PID LIMIT ENFORCEMENT: PASSED")
}

func testCPUQuotaEnforcement(
	t *testing.T,
	manager *Manager,
) {
	t.Helper()

	const (
		cpuQuota  int64 = 10000
		cpuPeriod int64 = 100000
	)

	group, err := manager.Create(Limits{
		CPUQuotaMicros:  cpuQuota,
		CPUPeriodMicros: cpuPeriod,
		MemoryBytes:     256 * 1024 * 1024,
		MemorySwapBytes: 0,
		PidsMax:         8,
	})
	if err != nil {
		t.Fatalf("create CPU-limit cgroup: %v", err)
	}

	defer func() {
		if !group.IsRemoved() {
			ctx, cancel := context.WithTimeout(
				context.Background(),
				10*time.Second,
			)
			defer cancel()

			if err := group.Destroy(ctx, 10*time.Millisecond); err != nil {
				t.Errorf("destroy CPU-limit cgroup: %v", err)
			}
		}
	}()

	cpuMax, err := os.ReadFile(filepath.Join(group.path, "cpu.max"))
	if err != nil {
		t.Fatalf("read cpu.max: %v", err)
	}

	if strings.TrimSpace(string(cpuMax)) != "10000 100000" {
		t.Fatalf("cpu.max = %q, want 10000 100000", cpuMax)
	}

	// This trusted host-side workload deliberately consumes CPU.
	// It is not subject to the untrusted Python seccomp policy.
	script := `
import time

deadline = time.monotonic() + 2.0
value = 1

while time.monotonic() < deadline:
    value = (value * 33 + 17) % 1000000007

print(value)
`

	cmd := exec.Command(
		"/usr/bin/python3.14",
		"-c",
		script,
	)

	if err := group.Start(cmd); err != nil {
		t.Fatalf("start CPU-bound process: %v", err)
	}

	if err := cmd.Wait(); err != nil {
		t.Fatalf("CPU-bound process failed: %v", err)
	}

	// Read kernel statistics before the cgroup is destroyed.
	statData, err := os.ReadFile(filepath.Join(group.path, "cpu.stat"))
	if err != nil {
		t.Fatalf("read cpu.stat: %v", err)
	}

	stats := make(map[string]uint64)

	for _, line := range strings.Split(string(statData), "\n") {
		fields := strings.Fields(line)

		if len(fields) != 2 {
			continue
		}

		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			t.Fatalf("parse cpu.stat entry %q: %v", line, err)
		}

		stats[fields[0]] = value
	}

	periods, periodsOK := stats["nr_periods"]
	throttled, throttledOK := stats["nr_throttled"]
	throttledUsec, usecOK := stats["throttled_usec"]

	if !periodsOK || !throttledOK || !usecOK {
		t.Fatalf("cpu.stat missing expected counters: %s", statData)
	}

	if periods == 0 {
		t.Fatal("kernel recorded no CPU quota periods")
	}

	if throttled == 0 {
		t.Fatalf(
			"CPU quota did not throttle execution: cpu.stat=%s",
			statData,
		)
	}

	if throttledUsec == 0 {
		t.Fatalf(
			"throttled_usec = 0 despite throttled periods: %s",
			statData,
		)
	}

	t.Logf("CPU periods: %d", periods)
	t.Logf("Throttled periods: %d", throttled)
	t.Logf("Total throttled time: %d microseconds", throttledUsec)

	t.Log("REAL CPU QUOTA ENFORCEMENT: PASSED")
}
