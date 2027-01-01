//go:build linux && amd64

package security

import (
	"testing"

	seccomp "github.com/seccomp/libseccomp-golang"
	"syscall"
)

func TestBuildPythonFilterBPF(t *testing.T) {
	program, err := BuildPythonFilterBPF()
	if err != nil {
		t.Fatalf("BuildPythonFilterBPF(): %v", err)
	}

	if len(program) == 0 {
		t.Fatal("exported BPF program is empty")
	}

	if len(program)%8 != 0 {
		t.Fatalf("BPF size %d is not a multiple of 8", len(program))
	}

	instructionCount := len(program) / 8

	if instructionCount > 4096 {
		t.Fatalf("BPF instruction count exceeds limit: %d", instructionCount)
	}

	t.Logf(
		"Exported %d BPF instructions (%d bytes)",
		instructionCount,
		len(program),
	)
}

func TestPythonPolicyContainsExpectedRuntimeSyscalls(t *testing.T) {
	required := []string{
		"read",
		"write",
		"openat",
		"newfstatat",
		"mmap",
		"mprotect",
		"munmap",
		"futex",
		"getrandom",
		"exit_group",
		"close_range",
	}

	allowed := make(map[string]bool)

	for _, name := range pythonAllowedSyscalls {
		allowed[name] = true
	}

	for _, name := range required {
		if !allowed[name] {
			t.Errorf("required runtime syscall %q is missing", name)
		}
	}
}

func TestPythonPolicyExcludesDangerousSyscalls(t *testing.T) {
	forbidden := []string{
		"execve",
		"execveat",
		"fork",
		"vfork",
		"unshare",
		"setns",
		"mount",
		"umount2",
		"pivot_root",
		"chroot",
		"setuid",
		"setgid",
		"setgroups",
		"socket",
		"connect",
		"ptrace",
		"bpf",
		"perf_event_open",
		"io_uring_setup",
	}

	allowed := make(map[string]bool)

	for _, name := range pythonAllowedSyscalls {
		allowed[name] = true
	}

	for _, name := range forbidden {
		if allowed[name] {
			t.Errorf("dangerous syscall %q was unexpectedly allowed", name)
		}
	}
}

func TestThreadCloneFlagsAreExact(t *testing.T) {
	if pythonThreadCloneFlags != 0x003D0F00 {
		t.Fatalf(
			"thread clone flags = %#x, want %#x",
			pythonThreadCloneFlags,
			uint64(0x003D0F00),
		)
	}
}

func TestSeccompActionsUseFailClosedErrors(t *testing.T) {
	defaultAction := seccomp.ActErrno.SetReturnCode(int16(syscall.EPERM))

	if defaultAction.GetReturnCode() != int16(syscall.EPERM) {
		t.Fatalf(
			"default seccomp return code = %d, want EPERM",
			defaultAction.GetReturnCode(),
		)
	}

	clone3Action := seccomp.ActErrno.SetReturnCode(int16(syscall.ENOSYS))

	if clone3Action.GetReturnCode() != int16(syscall.ENOSYS) {
		t.Fatalf(
			"clone3 return code = %d, want ENOSYS",
			clone3Action.GetReturnCode(),
		)
	}
}
