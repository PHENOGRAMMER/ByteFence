//go:build linux && amd64

package orchestrator

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/phenogrammer/bytefence/supervisor/internal/protocol"
)

func requiredIntegrationEnv(t *testing.T, name string) string {
	t.Helper()

	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("required integration environment variable %s is missing", name)
	}

	return value
}

func childCgroupDirectories(t *testing.T, root string) map[string]bool {
	t.Helper()

	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read cgroup root: %v", err)
	}

	result := make(map[string]bool)

	for _, entry := range entries {
		if entry.IsDir() {
			result[entry.Name()] = true
		}
	}

	return result
}

func TestExecuteIntegration(t *testing.T) {
	if os.Getenv("BYTEFENCE_ORCHESTRATOR_INTEGRATION") != "1" {
		t.Skip("set BYTEFENCE_ORCHESTRATOR_INTEGRATION=1 to enable sandbox execution test")
	}

	cgroupRoot := requiredIntegrationEnv(t, "BYTEFENCE_CGROUP_ROOT")
	lowerRootFS := requiredIntegrationEnv(t, "BYTEFENCE_ROOTFS_LOWER")
	executionsDir := requiredIntegrationEnv(t, "BYTEFENCE_ROOTFS_EXECUTIONS")
	supervisorPath := requiredIntegrationEnv(t, "BYTEFENCE_SUPERVISOR_BINARY")

	// Refuse to start if a previous execution left workspace data behind.
	workspaceEntries, err := os.ReadDir(executionsDir)
	if err != nil {
		t.Fatalf("inspect executions directory: %v", err)
	}

	if len(workspaceEntries) != 0 {
		t.Fatalf(
			"executions directory must be empty before the test; found %d entries",
			len(workspaceEntries),
		)
	}

	beforeCgroups := childCgroupDirectories(t, cgroupRoot)

	service, err := New(Config{
		CgroupRoot:     cgroupRoot,
		LowerRootFS:    lowerRootFS,
		ExecutionsDir:  executionsDir,
		SupervisorPath: supervisorPath,
	})
	if err != nil {
		t.Fatalf("initialize orchestrator: %v", err)
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		25*time.Second,
	)
	defer cancel()

	payload := protocol.ExecutePayload{
		Language:       "python",
		Code:           `print("BYTEFENCE_ORCHESTRATOR_EXECUTION_OK")`,
		TimeoutSeconds: 15,
		MemoryLimitMB:  256,
	}

	result, err := service.Execute(ctx, payload)
	if err != nil {
		t.Fatalf("execute Python inside ByteFence: %v", err)
	}

	if result.ExitCode != 0 {
		t.Fatalf("unexpected Python exit code: %d", result.ExitCode)
	}

	if result.TimedOut {
		t.Fatal("execution unexpectedly timed out")
	}

	if result.Cancelled {
		t.Fatal("execution was unexpectedly cancelled")
	}

	if result.StdoutTruncated {
		t.Fatal("stdout was unexpectedly truncated")
	}

	stdout := string(result.Stdout)

	requiredMarkers := []string{
		"BYTEFENCE_PRIVILEGE_DROP_OK",
		"BYTEFENCE_SECCOMP_INSTALL_OK",
		"BYTEFENCE_SECCOMP_ENFORCEMENT_OK",
		"BYTEFENCE_USER_SOURCE_STARTED",
		"BYTEFENCE_ORCHESTRATOR_EXECUTION_OK",
		"BYTEFENCE_USER_SOURCE_COMPLETED",
		"BYTEFENCE_INTERNAL_INIT_READY",
	}

	for _, marker := range requiredMarkers {
		if !strings.Contains(stdout, marker) {
			t.Errorf("required execution marker %q is missing", marker)
		}
	}

	// Every execution workspace must be removed after its cgroup is empty.
	remainingWorkspaces, err := os.ReadDir(executionsDir)
	if err != nil {
		t.Fatalf("inspect executions directory after execution: %v", err)
	}

	if len(remainingWorkspaces) != 0 {
		t.Errorf("execution workspace cleanup left %d entries", len(remainingWorkspaces))
	}

	// Every dynamically created execution cgroup must also be removed.
	afterCgroups := childCgroupDirectories(t, cgroupRoot)

	if !reflect.DeepEqual(beforeCgroups, afterCgroups) {
		t.Errorf(
			"execution cgroup cleanup mismatch: before=%v after=%v",
			beforeCgroups,
			afterCgroups,
		)
	}

	t.Logf("Execution exit code: %d", result.ExitCode)
	t.Logf("Execution duration: %s", result.Duration)
	t.Logf("Captured stdout: %d bytes", len(result.Stdout))
	t.Logf("Total stdout: %d bytes", result.StdoutTotalBytes)
	t.Logf("Captured stderr: %d bytes", len(result.Stderr))
	t.Logf("Execution workspace cleanup verified")
	t.Logf("Execution cgroup cleanup verified")
}
