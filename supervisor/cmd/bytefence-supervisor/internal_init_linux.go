//go:build linux && amd64

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/phenogrammer/bytefence/supervisor/internal/mounts"
	"github.com/phenogrammer/bytefence/supervisor/internal/rootfs"
)

const (
	overlayFSType uint64 = 0x794c7630
	procFSType    uint64 = 0x00009fa0
	tmpfsFSType   uint64 = 0x01021994
)

const oldRootMountDirectory = ".bytefence-oldroot"

type internalInitConfig struct {
	lowerRootFS   string
	executionsDir string
	executionID   string
	executeSource bool
}

type userExecutionExitError struct {
	code int
}

func (e *userExecutionExitError) Error() string {
	return fmt.Sprintf("Python program exited with status %d", e.code)
}

// runInternalInit prepares the isolated root filesystem and verifies
// the privilege transition in a separate, unprivileged child process.
//
// It must execute as PID 1 inside the newly created PID namespace.
// This stage does not execute submitted user code.
func runInternalInit(cfg internalInitConfig) error {
	if os.Getpid() != 1 {
		return fmt.Errorf(
			"internal init must run as PID 1; current PID is %d",
			os.Getpid(),
		)
	}

	if cfg.lowerRootFS == "" {
		return errors.New("lower root filesystem path is required")
	}

	if cfg.executionsDir == "" {
		return errors.New("executions directory path is required")
	}

	manager, err := rootfs.NewManager(rootfs.Config{
		LowerDir:      cfg.lowerRootFS,
		ExecutionsDir: cfg.executionsDir,
	})
	if err != nil {
		return fmt.Errorf("initialize rootfs manager: %w", err)
	}

	execution, err := manager.Open(cfg.executionID)
	if err != nil {
		return fmt.Errorf("open execution workspace: %w", err)
	}

	if err := mounts.MakeRootPrivate(); err != nil {
		return fmt.Errorf("make mount propagation private: %w", err)
	}

	if err := mounts.VerifyRootPrivate(); err != nil {
		return fmt.Errorf("verify private mount propagation: %w", err)
	}

	if err := execution.Mount(); err != nil {
		return fmt.Errorf("mount execution overlay: %w", err)
	}

	if err := execution.MountRuntime(
		rootfs.DefaultRuntimeMountConfig(),
	); err != nil {
		return fmt.Errorf("mount isolated runtime filesystems: %w", err)
	}

	if err := execution.PivotRoot(); err != nil {
		return fmt.Errorf("pivot into execution root: %w", err)
	}

	if err := verifyInternalRoot(); err != nil {
		return fmt.Errorf("verify isolated execution root: %w", err)
	}

	// The trusted bootstrap has finished all rootfs setup. Prevent submitted
	// code from writing to the host-backed OverlayFS upper layer. Runtime
	// tmpfs mounts such as /work and /tmp remain independently writable.
	if err := mounts.MakeRootReadOnly(); err != nil {
		return fmt.Errorf("make isolated execution root read-only: %w", err)
	}

	if cfg.executeSource {
		source := os.NewFile(3, "bytefence-source")

		if source == nil {
			return errors.New("source execution requested but inherited FD 3 is unavailable")
		}

		exitCode, err := runPythonSourceWithSeccomp(source)
		if err != nil {
			return fmt.Errorf("execute Python bootstrap: %w", err)
		}

		if exitCode != 0 {
			return &userExecutionExitError{code: exitCode}
		}

		fmt.Fprintln(os.Stdout, "BYTEFENCE_INTERNAL_INIT_READY")
		return nil
	}

	if err := verifyPrivilegeDrop(); err != nil {
		return fmt.Errorf("verify unprivileged execution identity: %w", err)
	}

	if err := verifySeccompBootstrap(); err != nil {
		return fmt.Errorf("verify seccomp bootstrap: %w", err)
	}

	fmt.Fprintln(os.Stdout, "BYTEFENCE_INTERNAL_INIT_READY")

	return nil
}

// verifyPrivilegeDrop runs the actual setpriv executable from the shifted
// Ubuntu rootfs and verifies the credentials seen by Python.
//
// The Python code is fixed trusted verification code. No submitted source
// code is accepted by this function.
func verifyPrivilegeDrop() error {
	const verificationScript = `
fields = {}

with open("/proc/self/status", encoding="ascii") as status:
    for line in status:
        if ":" in line:
            name, value = line.split(":", 1)
            fields[name] = value.strip()

expected_ids = ["65534"] * 4

for name in ("Uid", "Gid"):
    actual = fields.get(name, "").split()

    if actual != expected_ids:
        raise SystemExit(
            "FAIL: " + name + " = " + repr(actual)
        )

groups = fields.get("Groups", "").split()

if groups:
    raise SystemExit(
        "FAIL: supplementary groups = " + repr(groups)
    )

for name in (
    "CapInh",
    "CapPrm",
    "CapEff",
    "CapBnd",
    "CapAmb",
):
    actual = fields.get(name)

    if actual is None or int(actual, 16) != 0:
        raise SystemExit(
            "FAIL: " + name + " = " + repr(actual)
        )

if fields.get("NoNewPrivs") != "1":
    raise SystemExit(
        "FAIL: NoNewPrivs = " + repr(fields.get("NoNewPrivs"))
    )

# Confirm that the execution identity can write to its designated workspace.
with open("/work/.bytefence-privilege-check", "w", encoding="ascii") as f:
    f.write("ok")

print("BYTEFENCE_PRIVILEGE_DROP_OK", flush=True)
`

	ctx, cancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)
	defer cancel()

	cmd := exec.CommandContext(
		ctx,
		"/usr/bin/setpriv",
		"--bounding-set=-all",
		"--inh-caps=-all",
		"--ambient-caps=-all",
		"--clear-groups",
		"--regid=65534",
		"--reuid=65534",
		"--no-new-privs",
		"--",
		"/usr/bin/python3.14",
		"-I",
		"-c",
		verificationScript,
	)

	cmd.Dir = "/work"
	cmd.Env = []string{
		"HOME=/work",
		"PATH=/usr/bin:/bin",
		"LANG=C",
		"LC_ALL=C",
		"TMPDIR=/tmp",
	}

	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf(
			"setpriv verification process failed: %w; output: %s",
			err,
			output,
		)
	}

	if !strings.Contains(
		string(output),
		"BYTEFENCE_PRIVILEGE_DROP_OK",
	) {
		return fmt.Errorf(
			"privilege verification marker missing; output: %s",
			output,
		)
	}

	fmt.Fprint(os.Stdout, string(output))

	return nil
}

func verifyInternalRoot() error {
	if os.Getpid() != 1 {
		return fmt.Errorf(
			"execution init PID changed unexpectedly: %d",
			os.Getpid(),
		)
	}

	if err := verifyFilesystem("/", overlayFSType); err != nil {
		return fmt.Errorf("execution root is not OverlayFS: %w", err)
	}

	if err := verifyFilesystem("/proc", procFSType); err != nil {
		return fmt.Errorf("isolated procfs is unavailable: %w", err)
	}

	for _, path := range []string{
		"/dev",
		"/dev/shm",
		"/tmp",
		"/work",
		"/run",
	} {
		if err := verifyFilesystem(path, tmpfsFSType); err != nil {
			return fmt.Errorf("verify runtime mount %s: %w", path, err)
		}
	}

	if _, err := os.Stat("/proc/1/status"); err != nil {
		return fmt.Errorf("inspect namespace PID 1: %w", err)
	}

	if _, err := os.Lstat("/" + oldRootMountDirectory); err == nil {
		return errors.New("old-root mount directory remains accessible")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect old-root path: %w", err)
	}

	return nil
}

func verifyFilesystem(path string, expected uint64) error {
	var info syscall.Statfs_t

	if err := syscall.Statfs(path, &info); err != nil {
		return err
	}

	actual := uint64(info.Type)

	if actual != expected {
		return fmt.Errorf(
			"filesystem type for %s is %#x; expected %#x",
			path,
			actual,
			expected,
		)
	}

	return nil
}
