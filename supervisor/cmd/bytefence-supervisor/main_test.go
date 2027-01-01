package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVersionFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer

	exitCode := run(
		[]string{"-version"},
		&stdout,
		&stderr,
	)

	if exitCode != 0 {
		t.Fatalf("Expected exit code 0, got %d", exitCode)
	}

	expected := "ByteFence Supervisor 0.1.0-dev\n"

	if stdout.String() != expected {
		t.Fatalf("Expected %q, got %q", expected, stdout.String())
	}

	if stderr.Len() != 0 {
		t.Fatalf("Expected empty stderr, got %q", stderr.String())
	}
}

func TestEmptySocketPathRejected(t *testing.T) {
	var stdout, stderr bytes.Buffer

	exitCode := run(
		[]string{"-socket="},
		&stdout,
		&stderr,
	)

	if exitCode == 0 {
		t.Fatal("Expected empty socket path to be rejected")
	}

	if !strings.Contains(stderr.String(), "socket path cannot be empty") {
		t.Fatalf("Unexpected error message: %s", stderr.String())
	}
}

func TestUnknownFlagIsRejected(t *testing.T) {
	var stdout, stderr bytes.Buffer

	exitCode := run(
		[]string{"-unknown"},
		&stdout,
		&stderr,
	)

	if exitCode == 0 {
		t.Fatal("Expected unknown flag to be rejected")
	}
}

func TestInternalInitRequiresConfiguration(t *testing.T) {
	var stdout, stderr bytes.Buffer

	exitCode := run(
		[]string{"--internal-init"},
		&stdout,
		&stderr,
	)

	if exitCode == 0 {
		t.Fatal("Expected incomplete internal-init configuration to fail")
	}

	if !strings.Contains(
		stderr.String(),
		"--rootfs-lower, --executions-dir and --execution-id are required",
	) {
		t.Fatalf("Unexpected error: %s", stderr.String())
	}
}

func TestInternalInitConfigurationRequiresInternalInit(t *testing.T) {
	var stdout, stderr bytes.Buffer

	exitCode := run(
		[]string{"--rootfs-lower=/tmp"},
		&stdout,
		&stderr,
	)

	if exitCode == 0 {
		t.Fatal("Expected internal-init arguments without the mode to fail")
	}

	if !strings.Contains(
		stderr.String(),
		"requires --internal-init",
	) {
		t.Fatalf("Unexpected error: %s", stderr.String())
	}
}

func TestInternalInitRejectsNonPIDOne(t *testing.T) {
	var stdout, stderr bytes.Buffer

	exitCode := run(
		[]string{
			"--internal-init",
			"--rootfs-lower=/tmp",
			"--executions-dir=/tmp",
			"--execution-id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		},
		&stdout,
		&stderr,
	)

	if exitCode == 0 {
		t.Fatal("Expected internal initialization outside PID namespace to fail")
	}

	if !strings.Contains(stderr.String(), "must run as PID 1") {
		t.Fatalf("Unexpected error: %s", stderr.String())
	}
}

func TestExecuteSourceRequiresInternalInit(t *testing.T) {
	var stdout, stderr bytes.Buffer

	exitCode := run(
		[]string{"--execute-source"},
		&stdout,
		&stderr,
	)

	if exitCode == 0 {
		t.Fatal("expected execute-source without internal-init to fail")
	}

	if !strings.Contains(stderr.String(), "requires --internal-init") {
		t.Fatalf("unexpected error: %s", stderr.String())
	}
}

func TestExecutionBackendDisabledByDefault(t *testing.T) {
	t.Setenv("BYTEFENCE_ENABLE_EXECUTION", "")

	executor, err := executionBackendFromEnvironment()
	if err != nil {
		t.Fatalf("unexpected initialization error: %v", err)
	}

	if executor != nil {
		t.Fatal("execution backend must be nil when execution is disabled")
	}
}

func TestExecutionBackendRejectsInvalidSwitch(t *testing.T) {
	t.Setenv("BYTEFENCE_ENABLE_EXECUTION", "true")

	_, err := executionBackendFromEnvironment()
	if err == nil {
		t.Fatal("expected invalid execution switch to be rejected")
	}
}

func TestExecutionBackendRequiresConfiguration(t *testing.T) {
	t.Setenv("BYTEFENCE_ENABLE_EXECUTION", "1")

	t.Setenv("BYTEFENCE_CGROUP_ROOT", "")
	t.Setenv("BYTEFENCE_ROOTFS_LOWER", "")
	t.Setenv("BYTEFENCE_ROOTFS_EXECUTIONS", "")

	_, err := executionBackendFromEnvironment()
	if err == nil {
		t.Fatal("expected incomplete execution configuration to be rejected")
	}
}
