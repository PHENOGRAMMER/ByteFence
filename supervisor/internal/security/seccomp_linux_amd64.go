//go:build linux && amd64

package security

import (
	"fmt"
	"syscall"

	seccomp "github.com/seccomp/libseccomp-golang"
)

const (
	// PR_SET_NAME: allow a Python thread to set its thread name.
	prSetName uint64 = 15

	// PR_GET_AUXV: allow the runtime's auxiliary-vector query.
	prGetAuxv uint64 = 0x41555856

	// TCGETS2: terminal attribute query observed in the Python trace.
	tcgets2Request uint64 = 0x802C542A

	// Exact clone flags observed for Python's pthread creation on the
	// current Ubuntu 26.04 / glibc amd64 environment.
	//
	// We deliberately use an exact match rather than permitting arbitrary
	// clone flags. If the runtime changes, thread creation fails closed.
	pythonThreadCloneFlags uint64 = 0x003D0F00
)

// pythonAllowedSyscalls contains the initial syscall allowlist.
//
// execve, execveat, fork, vfork, socket, mount, setns and other
// privileged operations are intentionally absent.
//
// This is an initial Python profile, not a claim that every Python
// package or native extension is supported.
var pythonAllowedSyscalls = []string{
	"access",
	"arch_prctl",
	"brk",
	"chdir",
	"close",
	"close_range",
	"clock_gettime",
	"clock_nanosleep",
	"epoll_create1",
	"exit",
	"exit_group",
	"faccessat",
	"faccessat2",
	"fcntl",
	"fstat",
	"ftruncate",
	"futex",
	"getcwd",
	"getdents64",
	"getegid",
	"geteuid",
	"getgid",
	"getgroups",
	"getpid",
	"getrandom",
	"gettid",
	"gettimeofday",
	"getuid",
	"lseek",
	"madvise",
	"mkdir",
	"mmap",
	"mprotect",
	"mremap",
	"munmap",
	"newfstatat",
	"openat",
	"poll",
	"pread64",
	"prlimit64",
	"read",
	"readlink",
	"readlinkat",
	"rmdir",
	"rseq",
	"rt_sigaction",
	"rt_sigprocmask",
	"rt_sigreturn",
	"sched_getaffinity",
	"set_robust_list",
	"set_tid_address",
	"sigaltstack",
	"statfs",
	"statx",
	"unlink",
	"write",
}

// BuildPythonFilterBPF constructs the initial Python seccomp filter
// and returns its raw classic-BPF instructions.
//
// IMPORTANT:
// This function does not load the filter into the calling process.
// The trusted Python bootstrap will load the exported BPF after the
// interpreter has started and before submitted code is executed.
//
// The bootstrap must set PR_SET_NO_NEW_PRIVS before loading the filter.
func BuildPythonFilterBPF() ([]byte, error) {
	defaultAction := seccomp.ActErrno.SetReturnCode(
		int16(syscall.EPERM),
	)

	filter, err := seccomp.NewFilter(defaultAction)
	if err != nil {
		return nil, fmt.Errorf("create seccomp filter: %w", err)
	}
	defer filter.Release()

	if err := filter.SetBadArchAction(seccomp.ActKillProcess); err != nil {
		return nil, fmt.Errorf("set bad-architecture action: %w", err)
	}

	if err := filter.SetOptimize(2); err != nil {
		return nil, fmt.Errorf("optimize seccomp filter: %w", err)
	}

	// Add the reviewed unconditional Python runtime syscalls.
	for _, name := range pythonAllowedSyscalls {
		if err := addUnconditionalRule(
			filter,
			name,
			seccomp.ActAllow,
		); err != nil {
			return nil, err
		}
	}

	// clone3 receives a pointer to struct clone_args. Its contents cannot
	// be inspected using ordinary seccomp syscall-argument comparisons.
	//
	// ENOSYS allows compatible libc implementations to fall back to clone.
	if err := addUnconditionalRule(
		filter,
		"clone3",
		seccomp.ActErrno.SetReturnCode(int16(syscall.ENOSYS)),
	); err != nil {
		return nil, err
	}

	// Permit only the exact pthread clone flags observed in our current
	// Python runtime profile. Other clone operations remain denied.
	cloneCondition, err := seccomp.MakeCondition(
		0,
		seccomp.CompareEqual,
		pythonThreadCloneFlags,
	)
	if err != nil {
		return nil, fmt.Errorf("create clone condition: %w", err)
	}

	if err := addConditionalRule(
		filter,
		"clone",
		seccomp.ActAllow,
		[]seccomp.ScmpCondition{cloneCondition},
	); err != nil {
		return nil, err
	}

	// Restrict prctl to two harmless operations.
	for _, operation := range []uint64{
		prGetAuxv,
		prSetName,
	} {
		condition, err := seccomp.MakeCondition(
			0,
			seccomp.CompareEqual,
			operation,
		)
		if err != nil {
			return nil, fmt.Errorf("create prctl condition: %w", err)
		}

		if err := addConditionalRule(
			filter,
			"prctl",
			seccomp.ActAllow,
			[]seccomp.ScmpCondition{condition},
		); err != nil {
			return nil, err
		}
	}

	// Allow only TCGETS2 terminal queries on stdin/stdout/stderr.
	//
	// We do not allow unrestricted ioctl operations.
	fdCondition, err := seccomp.MakeCondition(
		0,
		seccomp.CompareLessOrEqual,
		2,
	)
	if err != nil {
		return nil, fmt.Errorf("create ioctl FD condition: %w", err)
	}

	requestCondition, err := seccomp.MakeCondition(
		1,
		seccomp.CompareEqual,
		tcgets2Request,
	)
	if err != nil {
		return nil, fmt.Errorf("create ioctl request condition: %w", err)
	}

	if err := addConditionalRule(
		filter,
		"ioctl",
		seccomp.ActAllow,
		[]seccomp.ScmpCondition{
			fdCondition,
			requestCondition,
		},
	); err != nil {
		return nil, err
	}

	// Export BPF without installing it in the Go supervisor.
	program, err := filter.ExportBPFMem()
	if err != nil {
		return nil, fmt.Errorf("export seccomp BPF: %w", err)
	}

	// struct sock_filter is eight bytes on Linux.
	if len(program) == 0 || len(program)%8 != 0 {
		return nil, fmt.Errorf(
			"invalid exported BPF length: %d",
			len(program),
		)
	}

	// Linux limits the number of classic-BPF instructions per program.
	if len(program)/8 > 4096 {
		return nil, fmt.Errorf(
			"seccomp BPF exceeds instruction limit: %d",
			len(program)/8,
		)
	}

	return program, nil
}

func addUnconditionalRule(
	filter *seccomp.ScmpFilter,
	name string,
	action seccomp.ScmpAction,
) error {
	call, err := seccomp.GetSyscallFromName(name)
	if err != nil {
		return fmt.Errorf("resolve syscall %q: %w", name, err)
	}

	if err := filter.AddRule(call, action); err != nil {
		return fmt.Errorf("add syscall rule %q: %w", name, err)
	}

	return nil
}

func addConditionalRule(
	filter *seccomp.ScmpFilter,
	name string,
	action seccomp.ScmpAction,
	conditions []seccomp.ScmpCondition,
) error {
	call, err := seccomp.GetSyscallFromName(name)
	if err != nil {
		return fmt.Errorf("resolve syscall %q: %w", name, err)
	}

	if err := filter.AddRuleConditional(call, action, conditions); err != nil {
		return fmt.Errorf("add conditional syscall rule %q: %w", name, err)
	}

	return nil
}
