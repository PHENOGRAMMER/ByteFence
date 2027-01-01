//go:build linux && amd64

package launcher

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/phenogrammer/bytefence/supervisor/internal/cgroups"
	"github.com/phenogrammer/bytefence/supervisor/internal/execution"
	"github.com/phenogrammer/bytefence/supervisor/internal/rootfs"
)

const internalInitIntegrationEnv = "BYTEFENCE_INTERNAL_INIT_INTEGRATION"

func TestInternalInitRootfsIntegration(t *testing.T) {
	if os.Getenv(internalInitIntegrationEnv) != "1" {
		t.Skip("set BYTEFENCE_INTERNAL_INIT_INTEGRATION=1 to enable rootfs integration test")
	}

	lowerRootFS := os.Getenv("BYTEFENCE_ROOTFS_LOWER")
	if lowerRootFS == "" {
		t.Fatal("BYTEFENCE_ROOTFS_LOWER must identify the shifted Ubuntu rootfs")
	}

	cgroupRoot := os.Getenv("BYTEFENCE_CGROUP_ROOT")
	if cgroupRoot == "" {
		t.Fatal("BYTEFENCE_CGROUP_ROOT must identify the delegated execution cgroup parent")
	}

	if _, err := os.Stat(filepath.Join(lowerRootFS, "usr/bin/python3.14")); err != nil {
		t.Fatalf("shifted rootfs is unavailable: %v", err)
	}

	// Locate the supervisor module root from this package's test directory.
	workingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}

	repositoryRoot := filepath.Clean(
		filepath.Join(workingDirectory, "../.."),
	)

	temporaryDirectory := t.TempDir()
	supervisorBinary := filepath.Join(
		temporaryDirectory,
		"bytefence-supervisor",
	)

	// Build the actual supervisor executable used by the namespace init.
	build := exec.Command(
		"go",
		"build",
		"-o",
		supervisorBinary,
		"./cmd/bytefence-supervisor",
	)
	build.Dir = repositoryRoot

	buildOutput, err := build.CombinedOutput()
	if err != nil {
		t.Fatalf(
			"build ByteFence supervisor: %v\n%s",
			err,
			buildOutput,
		)
	}

	// Allocate a fresh execution workspace.
	executionsDirectory := filepath.Join(
		temporaryDirectory,
		"executions",
	)

	if err := os.Mkdir(executionsDirectory, 0700); err != nil {
		t.Fatalf("create executions directory: %v", err)
	}

	rootfsManager, err := rootfs.NewManager(rootfs.Config{
		LowerDir:      lowerRootFS,
		ExecutionsDir: executionsDirectory,
	})
	if err != nil {
		t.Fatalf("create rootfs manager: %v", err)
	}

	executionWorkspace, err := rootfsManager.Create()
	if err != nil {
		t.Fatalf("create rootfs execution workspace: %v", err)
	}

	cgroupManager, err := cgroups.NewManager(cgroupRoot)
	if err != nil {
		_ = executionWorkspace.Cleanup()
		t.Fatalf("create cgroup manager: %v", err)
	}

	group, err := cgroupManager.Create(cgroups.Limits{
		CPUQuotaMicros:  100000,
		CPUPeriodMicros: 100000,
		MemoryBytes:     256 * 1024 * 1024,
		MemorySwapBytes: 0,
		PidsMax:         64,
	})
	if err != nil {
		_ = executionWorkspace.Cleanup()
		t.Fatalf("create execution cgroup: %v", err)
	}

	var command *exec.Cmd
	var waitChannel chan error
	waitStarted := false
	waitCollected := false

	// Cleanup ordering is security-sensitive:
	// 1. Kill the entire execution cgroup if necessary.
	// 2. Reap the outer process.
	// 3. Wait for the cgroup to become empty and remove it.
	// 4. Only then remove the execution workspace.
	t.Cleanup(func() {
		if waitStarted && !waitCollected {
			if err := group.Kill(); err != nil {
				t.Errorf("kill integration cgroup during cleanup: %v", err)
			}

			select {
			case <-waitChannel:
				waitCollected = true

			case <-time.After(5 * time.Second):
				t.Error("timed out reaping namespace launcher")
			}
		}

		ctx, cancel := context.WithTimeout(
			context.Background(),
			10*time.Second,
		)
		defer cancel()

		if err := group.Destroy(ctx, 10*time.Millisecond); err != nil {
			t.Errorf("destroy integration cgroup: %v", err)
			// Do not remove the workspace if cgroup cleanup failed.
			return
		}

		if err := executionWorkspace.Cleanup(); err != nil {
			t.Errorf("clean up execution workspace: %v", err)
		}
	})

	config := NamespaceConfig{
		UnsharePath:    "/usr/bin/unshare",
		SupervisorPath: supervisorBinary,
		LowerRootFS:    lowerRootFS,
		ExecutionsDir:  executionsDirectory,
		ExecutionID:    executionWorkspace.ID(),
		ExecuteSource:  true,
	}

	sourceCode := []byte(
		"import errno\n" +
			"import socket\n" +
			"import os\n" +
			"fds = []\n" +
			"for entry in os.listdir('/proc/self/fd'):\n" +
			"    if entry.isdigit():\n" +
			"        fd = int(entry)\n" +
			"        try:\n" +
			"            os.fstat(fd)\n" +
			"        except OSError as exc:\n" +
			"            if exc.errno != errno.EBADF:\n" +
			"                raise\n" +
			"        else:\n" +
			"            fds.append(fd)\n" +
			"assert sorted(fds) == [0, 1, 2], f'unexpected open descriptors: {fds}'\n" +
			"print('BYTEFENCE_USER_FD_SANITIZATION_OK', flush=True)\n" +
			"print('BYTEFENCE_USER_CODE_OK', flush=True)\n" +
			"try:\n" +
			"    socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n" +
			"except OSError as exc:\n" +
			"    assert exc.errno == errno.EPERM\n" +
			"else:\n" +
			"    raise AssertionError('socket unexpectedly succeeded')\n" +
			"print('BYTEFENCE_USER_SOCKET_DENIED_OK', flush=True)\n",
	)

	sourceFile, err := execution.CreateSealedSource(sourceCode)
	if err != nil {
		t.Fatalf("create sealed source descriptor: %v", err)
	}

	command, err = NewNamespaceCommandWithFiles(config, sourceFile)
	if err != nil {
		_ = sourceFile.Close()
		t.Fatalf("build internal-init namespace command: %v", err)
	}

	// Capture trusted bootstrap diagnostics and integration-test output.
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	command.Stdout = &stdout
	command.Stderr = &stderr

	// Use the same atomic cgroup placement primitive as the production launcher.
	if err := group.Start(command); err != nil {
		_ = sourceFile.Close()
		t.Fatalf("start internal init atomically in cgroup: %v", err)
	}

	if err := sourceFile.Close(); err != nil {
		t.Fatalf("close parent sealed source descriptor: %v", err)
	}

	waitChannel = make(chan error, 1)
	waitStarted = true

	go func() {
		waitChannel <- command.Wait()
	}()

	// Internal init should finish its filesystem preparation and exit.
	// A timeout triggers cgroup-wide termination.
	select {
	case waitErr := <-waitChannel:
		waitCollected = true

		if waitErr != nil {
			t.Fatalf(
				"internal init failed: %v\nstdout:\n%s\nstderr:\n%s",
				waitErr,
				stdout.String(),
				stderr.String(),
			)
		}

	case <-time.After(20 * time.Second):
		if err := group.Kill(); err != nil {
			t.Fatalf("kill timed-out internal init: %v", err)
		}

		select {
		case <-waitChannel:
			waitCollected = true

		case <-time.After(5 * time.Second):
			t.Fatal("internal init did not terminate after cgroup.kill")
		}

		t.Fatalf(
			"internal init timed out\nstdout:\n%s\nstderr:\n%s",
			stdout.String(),
			stderr.String(),
		)
	}

	output := stdout.String()

	if !strings.Contains(output, "BYTEFENCE_INTERNAL_INIT_READY") {
		t.Fatalf(
			"internal init exited successfully without its readiness marker\nstdout:\n%s\nstderr:\n%s",
			output,
			stderr.String(),
		)
	}

	if !strings.Contains(output, "BYTEFENCE_PRIVILEGE_DROP_OK") {
		t.Fatalf(
			"privilege transition verification marker missing\nstdout:\n%s\nstderr:\n%s",
			output,
			stderr.String(),
		)
	}

	for _, marker := range []string{
		"BYTEFENCE_SECCOMP_INSTALL_OK",
		"BYTEFENCE_SECCOMP_ENFORCEMENT_OK",
		"BYTEFENCE_BOOTSTRAP_FDS_CLOSED",
		"BYTEFENCE_USER_FD_SANITIZATION_OK",
		"BYTEFENCE_USER_SOURCE_STARTED",
		"BYTEFENCE_USER_CODE_OK",
		"BYTEFENCE_USER_SOCKET_DENIED_OK",
		"BYTEFENCE_USER_SOURCE_COMPLETED",
	} {
		if !strings.Contains(output, marker) {
			t.Fatalf(
				"seccomp verification marker %q missing\nstdout:\n%s\nstderr:\n%s",
				marker,
				output,
				stderr.String(),
			)
		}
	}

	if strings.Contains(stderr.String(), "Internal initialization failed") {
		t.Fatalf(
			"internal init reported an error:\n%s",
			stderr.String(),
		)
	}

	// The execution must have no remaining processes before its workspace
	// is eligible for cleanup.
	events, err := os.ReadFile(
		filepath.Join(
			cgroupRoot,
			group.ID(),
			"cgroup.events",
		),
	)
	if err != nil {
		t.Fatalf("read execution cgroup events: %v", err)
	}

	if !strings.Contains(string(events), "populated 0") {
		t.Fatalf(
			"execution cgroup is still populated:\n%s",
			events,
		)
	}

	t.Logf("Supervisor binary: %s", supervisorBinary)
	t.Logf("Execution ID: %s", executionWorkspace.ID())
	t.Logf("Execution cgroup: %s", group.ID())
	t.Log("Actual supervisor entered internal-init mode")
	t.Log("OverlayFS was mounted and became the process root")
	t.Log("Runtime filesystems were mounted and verified")
	t.Log("Old root was detached")
	t.Log("Internal init exited successfully")
	t.Log("Execution cgroup contains no remaining processes")

}
