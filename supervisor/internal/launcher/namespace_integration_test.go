//go:build linux && amd64

package launcher

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/phenogrammer/bytefence/supervisor/internal/cgroups"
)

const launcherIntegrationEnv = "BYTEFENCE_LAUNCHER_INTEGRATION"

func TestNamespaceLauncherCgroupIntegration(t *testing.T) {
	if os.Getenv(launcherIntegrationEnv) != "1" {
		t.Skip("set BYTEFENCE_LAUNCHER_INTEGRATION=1 to enable namespace launcher integration test")
	}

	cgroupRoot := os.Getenv("BYTEFENCE_CGROUP_ROOT")
	if cgroupRoot == "" {
		t.Fatal("BYTEFENCE_CGROUP_ROOT must identify a delegated cgroup v2 parent")
	}

	manager, err := cgroups.NewManager(cgroupRoot)
	if err != nil {
		t.Fatalf("create cgroup manager: %v", err)
	}

	group, err := manager.Create(cgroups.Limits{
		CPUQuotaMicros:  100000,
		CPUPeriodMicros: 100000,
		MemoryBytes:     256 * 1024 * 1024,
		MemorySwapBytes: 0,
		PidsMax:         64,
	})
	if err != nil {
		t.Fatalf("create integration cgroup: %v", err)
	}

	var cmd *exec.Cmd
	var waitCh chan error
	waitCollected := false

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(
			context.Background(),
			10*time.Second,
		)
		defer cancel()

		if err := group.Destroy(ctx, 10*time.Millisecond); err != nil {
			t.Errorf("destroy integration cgroup: %v", err)
		}

		if waitCh != nil && !waitCollected {
			select {
			case <-waitCh:
				waitCollected = true
			case <-time.After(5 * time.Second):
				t.Error("timed out waiting for namespace launcher process")
			}
		}
	})

	base := t.TempDir()

	lowerRootFS := filepath.Join(base, "lower")
	executionsDir := filepath.Join(base, "executions")
	supervisorProbe := filepath.Join(base, "namespace-init-probe")
	reportPath := filepath.Join(base, "namespace-report.txt")

	for _, directory := range []string{
		lowerRootFS,
		executionsDir,
	} {
		if err := os.Mkdir(directory, 0755); err != nil {
			t.Fatalf("create test directory %s: %v", directory, err)
		}
	}

	// The shell reads its own /proc entries using shell built-ins.
	// This avoids recording the PID of a short-lived awk or sed process.
	//
	// NSpid contains the PID in each nested PID namespace. The first
	// value is the host-visible PID; the last value must be 1 because
	// this shell is the init process of the new PID namespace.
	//
	// exec sleep preserves the shell's PID, keeping the reported host
	// PID alive until the integration test inspects cgroup.procs.
	script := fmt.Sprintf(`#!/bin/sh
set -eu

{
    while IFS= read -r line; do
        case "$line" in
            NSpid:*)
                printf 'nspid=%%s\n' "${line#NSpid:}"
                ;;
        esac
    done < /proc/self/status

    for ns in user pid mnt net ipc uts; do
        printf '%%s=' "$ns"
        readlink "/proc/self/ns/$ns"
    done

    while IFS= read -r line; do
        case "$line" in
            0::*)
                printf 'cgroup=%%s\n' "${line#0::}"
                ;;
        esac
    done < /proc/self/cgroup
 } > %s
printf 'ready=1\n' >> %s

exec /bin/sleep 30
`, shellQuote(reportPath), shellQuote(reportPath))

	if err := os.WriteFile(
		supervisorProbe,
		[]byte(script),
		0755,
	); err != nil {
		t.Fatalf("write namespace probe: %v", err)
	}

	cfg := NamespaceConfig{
		UnsharePath:    "/usr/bin/unshare",
		SupervisorPath: supervisorProbe,
		LowerRootFS:    lowerRootFS,
		ExecutionsDir:  executionsDir,
		ExecutionID:    strings.Repeat("b", 32),
	}

	cmd, err = StartInCgroup(group, cfg)
	if err != nil {
		t.Fatalf("start namespace command in cgroup: %v", err)
	}

	waitCh = make(chan error, 1)

	go func() {
		waitCh <- cmd.Wait()
	}()

	// Wait until namespace PID 1 has written its report.
	var report []byte

	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()

	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()

	for {
		data, readErr := os.ReadFile(reportPath)

		if readErr == nil {
			// The report file becomes visible before its contents are complete.
			// Wait for the final completion marker before parsing it.
			if strings.HasSuffix(string(data), "ready=1\n") {
				report = data
				break
			}
		} else if !errors.Is(readErr, os.ErrNotExist) {
			t.Fatalf("read namespace report: %v", readErr)
		}

		select {
		case processErr := <-waitCh:
			waitCollected = true
			t.Fatalf(
				"namespace launcher exited before reporting: %v",
				processErr,
			)

		case <-deadline.C:
			t.Fatal("timed out waiting for namespace report")

		case <-ticker.C:
		}
	}

	fields := parseNamespaceReport(string(report))

	// NSpid values are ordered from the outermost PID namespace
	// to the innermost PID namespace.
	nspids := strings.Fields(fields["nspid"])

	if len(nspids) < 2 {
		t.Fatalf(
			"expected a nested NSpid mapping, got %q",
			fields["nspid"],
		)
	}

	if nspids[len(nspids)-1] != "1" {
		t.Fatalf(
			"namespace init PID = %q, want 1; NSpid=%v",
			nspids[len(nspids)-1],
			nspids,
		)
	}

	// The first NSpid value is the host-visible PID.
	childPID, err := strconv.Atoi(nspids[0])
	if err != nil || childPID <= 0 {
		t.Fatalf(
			"invalid host PID in NSpid mapping %v: %v",
			nspids,
			err,
		)
	}

	// Verify both the outer unshare process and namespace PID 1
	// belong directly to the target cgroup.
	cgroupDirectory := filepath.Join(cgroupRoot, group.ID())

	procsData, err := os.ReadFile(
		filepath.Join(cgroupDirectory, "cgroup.procs"),
	)
	if err != nil {
		t.Fatalf("read target cgroup.procs: %v", err)
	}

	memberPIDs := make(map[string]bool)

	for _, pid := range strings.Fields(string(procsData)) {
		memberPIDs[pid] = true
	}

	outerPID := strconv.Itoa(cmd.Process.Pid)

	if !memberPIDs[outerPID] {
		t.Fatalf(
			"outer unshare PID %s is not in target cgroup; members=%v",
			outerPID,
			memberPIDs,
		)
	}

	hostChildPID := strconv.Itoa(childPID)

	if !memberPIDs[hostChildPID] {
		t.Fatalf(
			"namespace init host PID %s is not in target cgroup; NSpid=%v members=%v",
			hostChildPID,
			nspids,
			memberPIDs,
		)
	}

	// Verify all six namespace identifiers differ from the host.
	for _, namespace := range []string{
		"user",
		"pid",
		"mnt",
		"net",
		"ipc",
		"uts",
	} {
		childNamespace := fields[namespace]

		if childNamespace == "" {
			t.Fatalf("namespace report is missing %q", namespace)
		}

		hostNamespace, err := os.Readlink(
			filepath.Join("/proc/self/ns", namespace),
		)
		if err != nil {
			t.Fatalf("read host %s namespace: %v", namespace, err)
		}

		if childNamespace == hostNamespace {
			t.Errorf(
				"%s namespace is not isolated: both report %q",
				namespace,
				childNamespace,
			)
		}
	}

	t.Logf("Outer unshare PID: %d", cmd.Process.Pid)
	t.Logf("Namespace init host PID: %d", childPID)
	t.Logf("NSpid mapping: %v", nspids)
	t.Logf("Namespace-local init PID: %s", nspids[len(nspids)-1])
	t.Logf("Cgroup ID: %s", group.ID())

	for _, namespace := range []string{
		"user",
		"pid",
		"mnt",
		"net",
		"ipc",
		"uts",
	} {
		t.Logf("%s namespace: %s", namespace, fields[namespace])
	}

	t.Log("Outer launcher and namespace init are in the target cgroup")
	t.Log("All six namespaces are distinct from the host")
	t.Log("Both processes are verified in the target cgroup through cgroup.procs")
}

func parseNamespaceReport(report string) map[string]string {
	result := make(map[string]string)

	for _, line := range strings.Split(report, "\n") {
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}

		result[key] = strings.TrimSpace(value)
	}

	return result
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}
