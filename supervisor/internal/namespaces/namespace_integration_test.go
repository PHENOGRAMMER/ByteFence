//go:build linux

package namespaces

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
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

	"github.com/phenogrammer/bytefence/supervisor/internal/cgroups"
	"github.com/phenogrammer/bytefence/supervisor/internal/mounts"
)

const (
	namespaceRootEnv   = "BYTEFENCE_CGROUP_ROOT"
	namespaceUIDEnv    = "BYTEFENCE_HOST_UID"
	namespaceGIDEnv    = "BYTEFENCE_HOST_GID"
	namespaceHelperEnv = "BYTEFENCE_NAMESPACE_HELPER"

	namespaceReportPrefix = "BYTEFENCE_NAMESPACE_REPORT:"
)

var namespacePaths = map[string]string{
	"user": "/proc/self/ns/user",
	"pid":  "/proc/self/ns/pid",
	"mnt":  "/proc/self/ns/mnt",
	"net":  "/proc/self/ns/net",
	"ipc":  "/proc/self/ns/ipc",
	"uts":  "/proc/self/ns/uts",
}

type namespaceReport struct {
	PID                      int               `json:"pid"`
	UID                      int               `json:"uid"`
	GID                      int               `json:"gid"`
	Namespaces               map[string]string `json:"namespaces"`
	UIDMap                   string            `json:"uid_map"`
	GIDMap                   string            `json:"gid_map"`
	Setgroups                string            `json:"setgroups"`
	MountPropagationVerified bool              `json:"mount_propagation_verified"`
}

// TestNamespaceIntegrationHelper runs only inside the isolated child.
// It reports its namespace state and then waits for parent termination.
func TestNamespaceIntegrationHelper(t *testing.T) {
	if os.Getenv(namespaceHelperEnv) != "1" {
		return
	}

	report := namespaceReport{
		PID:        os.Getpid(),
		UID:        os.Getuid(),
		GID:        os.Getgid(),
		Namespaces: make(map[string]string),
	}

	for name, path := range namespacePaths {
		value, err := os.Readlink(path)
		if err != nil {
			t.Fatalf("read %s namespace: %v", name, err)
		}
		report.Namespaces[name] = value
	}

	uidMap, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		t.Fatalf("read uid_map: %v", err)
	}
	report.UIDMap = string(uidMap)

	gidMap, err := os.ReadFile("/proc/self/gid_map")
	if err != nil {
		t.Fatalf("read gid_map: %v", err)
	}
	report.GIDMap = string(gidMap)

	setgroups, err := os.ReadFile("/proc/self/setgroups")
	if err != nil {
		t.Fatalf("read setgroups: %v", err)
	}
	report.Setgroups = strings.TrimSpace(string(setgroups))

	// This code runs inside the child's new mount namespace.
	// Never call MakeRootPrivate from the host-side supervisor.
	if err := mounts.MakeRootPrivate(); err != nil {
		t.Fatalf("Make mount propagation private: %v", err)
	}

	if err := mounts.VerifyRootPrivate(); err != nil {
		t.Fatalf("Verify private mount propagation: %v", err)
	}

	report.MountPropagationVerified = true

	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("encode namespace report: %v", err)
	}

	fmt.Fprintf(
		os.Stdout,
		"%s%s\n",
		namespaceReportPrefix,
		encoded,
	)

	// Keep the trusted helper alive until the parent kills its cgroup.
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// TestNamespaceIntegration verifies real namespace creation together
// with atomic cgroup placement. It is an opt-in privileged test.
//
// Required environment:
// BYTEFENCE_CGROUP_ROOT
// BYTEFENCE_HOST_UID
// BYTEFENCE_HOST_GID
func TestNamespaceIntegration(t *testing.T) {
	root := os.Getenv(namespaceRootEnv)
	if root == "" {
		t.Skip("set BYTEFENCE_CGROUP_ROOT to enable namespace integration")
	}

	if os.Geteuid() != 0 {
		t.Fatal("namespace integration test requires root privileges")
	}

	hostUID, err := strconv.Atoi(os.Getenv(namespaceUIDEnv))
	if err != nil || hostUID <= 0 {
		t.Fatal("BYTEFENCE_HOST_UID must contain your non-root Ubuntu UID")
	}

	hostGID, err := strconv.Atoi(os.Getenv(namespaceGIDEnv))
	if err != nil || hostGID <= 0 {
		t.Fatal("BYTEFENCE_HOST_GID must contain your non-root Ubuntu GID")
	}

	attr, err := NewSysProcAttrFor(hostUID, hostGID)
	if err != nil {
		t.Fatalf("Create namespace process attributes: %v", err)
	}

	// Capture the host namespace identities before launching the child.
	hostNamespaces := make(map[string]string)

	for name, path := range namespacePaths {
		value, err := os.Readlink(path)
		if err != nil {
			t.Fatalf("Read host %s namespace: %v", name, err)
		}
		hostNamespaces[name] = value
	}

	manager, err := cgroups.NewManager(root)
	if err != nil {
		t.Fatalf("Create cgroup manager: %v", err)
	}

	group, err := manager.Create(cgroups.Limits{
		CPUQuotaMicros:  100000,
		CPUPeriodMicros: 100000,
		MemoryBytes:     256 * 1024 * 1024,
		MemorySwapBytes: 0,
		PidsMax:         128,
	})
	if err != nil {
		t.Fatalf("Create namespace cgroup: %v", err)
	}

	t.Logf("Created cgroup: %s", group.ID())

	var command *exec.Cmd
	var childInput io.WriteCloser
	childStarted := false
	childWaited := false
	cleanupComplete := false

	defer func() {
		if cleanupComplete {
			return
		}

		if childStarted && !childWaited {
			_ = group.Kill()

			if childInput != nil {
				_ = childInput.Close()
			}

			if command != nil {
				_ = command.Wait()
			}
		}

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

	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("Find test executable: %v", err)
	}

	helperExecutable := stageNamespaceHelper(t, executable)

	command = exec.Command(
		helperExecutable,
		"-test.run=^TestNamespaceIntegrationHelper$",
	)

	command.Env = append(
		os.Environ(),
		namespaceHelperEnv+"=1",
	)

	command.SysProcAttr = attr

	stderr := &bytes.Buffer{}
	command.Stderr = stderr

	childInput, err = command.StdinPipe()
	if err != nil {
		t.Fatalf("Create helper stdin: %v", err)
	}

	childOutput, err := command.StdoutPipe()
	if err != nil {
		t.Fatalf("Create helper stdout: %v", err)
	}

	// The process enters the cgroup and all requested namespaces
	// as part of process creation. There is no post-start migration.
	if err := group.Start(command); err != nil {
		t.Fatalf("Start process inside cgroup and namespaces: %v", err)
	}

	childStarted = true

	hostPID := command.Process.Pid
	t.Logf("Started isolated helper; host PID: %d", hostPID)

	// Read the helper's namespace report with a deadline.
	type reportResult struct {
		report namespaceReport
		err    error
	}

	reportChannel := make(chan reportResult, 1)

	go func() {
		scanner := bufio.NewScanner(childOutput)

		for scanner.Scan() {
			line := scanner.Text()

			if !strings.HasPrefix(line, namespaceReportPrefix) {
				continue
			}

			var report namespaceReport

			data := strings.TrimPrefix(line, namespaceReportPrefix)

			if err := json.Unmarshal([]byte(data), &report); err != nil {
				reportChannel <- reportResult{err: err}
				return
			}

			reportChannel <- reportResult{report: report}
			return
		}

		err := scanner.Err()
		if err == nil {
			err = io.ErrUnexpectedEOF
		}

		reportChannel <- reportResult{err: err}
	}()

	var report namespaceReport

	select {
	case result := <-reportChannel:
		if result.err != nil {
			t.Fatalf(
				"Read namespace report: %v; helper stderr: %s",
				result.err,
				stderr.String(),
			)
		}
		report = result.report

	case <-time.After(5 * time.Second):
		t.Fatalf(
			"Timed out waiting for namespace report; helper stderr: %s",
			stderr.String(),
		)
	}

	// Verify PID and user identity inside the namespaces.
	if report.PID != 1 {
		t.Errorf("Expected child PID 1, got %d", report.PID)
	}

	if report.UID != 0 {
		t.Errorf("Expected namespace UID 0, got %d", report.UID)
	}

	if report.GID != 0 {
		t.Errorf("Expected namespace GID 0, got %d", report.GID)
	}

	t.Logf("PID inside namespace: %d", report.PID)
	t.Logf("UID/GID inside namespace: %d/%d", report.UID, report.GID)

	// Verify all six namespace identities differ from the host.
	for name, hostID := range hostNamespaces {
		childID, exists := report.Namespaces[name]

		if !exists {
			t.Errorf("Child did not report %s namespace", name)
			continue
		}

		if childID == hostID {
			t.Errorf(
				"%s namespace was not isolated: host=%s child=%s",
				name,
				hostID,
				childID,
			)
			continue
		}

		t.Logf("%s namespace: host=%s child=%s", name, hostID, childID)
	}

	// Verify the UID mapping: namespace UID 0 -> requested host UID.
	if err := verifyIDMap(report.UIDMap, hostUID); err != nil {
		t.Errorf("UID mapping verification failed: %v", err)
	}

	// Verify the GID mapping: namespace GID 0 -> requested host GID.
	if err := verifyIDMap(report.GIDMap, hostGID); err != nil {
		t.Errorf("GID mapping verification failed: %v", err)
	}

	if report.Setgroups != "deny" {
		t.Errorf("Expected setgroups=deny, got %q", report.Setgroups)
	}

	if !report.MountPropagationVerified {
		t.Fatal("Child did not verify private mount propagation")
	}

	t.Log("All mounts in the child namespace have private propagation")

	t.Logf("UID map: %s", strings.TrimSpace(report.UIDMap))
	t.Logf("GID map: %s", strings.TrimSpace(report.GIDMap))
	t.Logf("setgroups: %s", report.Setgroups)

	// Verify cgroup placement from the host's view.
	hostCgroup, err := os.ReadFile(
		filepath.Join("/proc", strconv.Itoa(hostPID), "cgroup"),
	)
	if err != nil {
		t.Fatalf("Read host process cgroup: %v", err)
	}

	if !strings.Contains(string(hostCgroup), group.ID()) {
		t.Fatalf(
			"Helper is not in expected cgroup %s: %s",
			group.ID(),
			hostCgroup,
		)
	}

	t.Log("Atomic cgroup placement verified")

	// Terminate the entire workload.
	if err := group.Kill(); err != nil {
		t.Fatalf("Kill namespace workload: %v", err)
	}

	_ = childInput.Close()

	waitErr := command.Wait()
	childWaited = true

	var exitError *exec.ExitError
	if !errors.As(waitErr, &exitError) {
		t.Fatalf("Expected helper termination by signal, got: %v", waitErr)
	}

	status, ok := exitError.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("Expected SIGKILL, got: %v", waitErr)
	}

	t.Log("Namespace helper terminated with SIGKILL")

	ctx, cancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)
	defer cancel()

	if err := group.WaitEmpty(ctx, 10*time.Millisecond); err != nil {
		t.Fatalf("Wait for namespace cgroup cleanup: %v", err)
	}

	t.Log("Cgroup reports populated 0")

	if err := group.Remove(ctx, 10*time.Millisecond); err != nil {
		t.Fatalf("Remove namespace cgroup: %v", err)
	}

	cleanupComplete = true

	t.Log("Namespace cgroup removed")
	t.Log("REAL NAMESPACE INTEGRATION TEST: PASSED")
}

func stageNamespaceHelper(t *testing.T, executable string) string {
	t.Helper()

	directory, err := os.MkdirTemp("", "bytefence-namespace-helper-")
	if err != nil {
		t.Fatalf("Create helper directory: %v", err)
	}

	t.Cleanup(func() {
		if err := os.RemoveAll(directory); err != nil {
			t.Errorf("Remove helper directory: %v", err)
		}
	})

	if err := os.Chmod(directory, 0o755); err != nil {
		t.Fatalf("Make helper directory accessible: %v", err)
	}

	data, err := os.ReadFile(executable)
	if err != nil {
		t.Fatalf("Read test executable: %v", err)
	}

	helper := filepath.Join(directory, "namespace-helper")
	if err := os.WriteFile(helper, data, 0o755); err != nil {
		t.Fatalf("Write namespace helper executable: %v", err)
	}

	if err := os.Chmod(helper, 0o755); err != nil {
		t.Fatalf("Make namespace helper executable: %v", err)
	}

	return helper
}

func verifyIDMap(mapping string, expectedHostID int) error {
	fields := strings.Fields(mapping)

	if len(fields) != 3 {
		return fmt.Errorf("expected one mapping line, got %q", mapping)
	}

	containerID, err := strconv.Atoi(fields[0])
	if err != nil {
		return fmt.Errorf("invalid container ID: %w", err)
	}

	hostID, err := strconv.Atoi(fields[1])
	if err != nil {
		return fmt.Errorf("invalid host ID: %w", err)
	}

	size, err := strconv.Atoi(fields[2])
	if err != nil {
		return fmt.Errorf("invalid mapping size: %w", err)
	}

	if containerID != 0 || hostID != expectedHostID || size != 1 {
		return fmt.Errorf(
			"expected 0 %d 1, got %s",
			expectedHostID,
			mapping,
		)
	}

	return nil
}
