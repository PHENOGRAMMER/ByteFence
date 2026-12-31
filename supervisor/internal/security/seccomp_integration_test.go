//go:build linux && amd64

package security

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPythonSeccompKernelIntegration(t *testing.T) {
	if os.Getenv("BYTEFENCE_SECCOMP_INTEGRATION") != "1" {
		t.Skip("set BYTEFENCE_SECCOMP_INTEGRATION=1 to run kernel integration test")
	}

	pythonPath := os.Getenv("BYTEFENCE_TEST_PYTHON")

	if pythonPath == "" {
		var err error
		pythonPath, err = exec.LookPath("python3.14")
		if err != nil {
			t.Fatalf("locate Python 3.14: %v", err)
		}
	}

	program, err := BuildPythonFilterBPF()
	if err != nil {
		t.Fatalf("BuildPythonFilterBPF(): %v", err)
	}

	filterPath := filepath.Join(t.TempDir(), "python-seccomp.bpf")

	if err := os.WriteFile(filterPath, program, 0600); err != nil {
		t.Fatalf("write BPF program: %v", err)
	}

	cmd := exec.Command(
		pythonPath,
		"-I",
		"-c",
		pythonSeccompIntegrationScript,
		filterPath,
	)

	output, err := cmd.CombinedOutput()

	if err != nil {
		t.Fatalf(
			"Python seccomp integration failed: %v\nOutput:\n%s",
			err,
			output,
		)
	}

	if !strings.Contains(string(output), "BYTEFENCE_SECCOMP_INTEGRATION_OK") {
		t.Fatalf("Python did not report successful integration:\n%s", output)
	}

	t.Log("Linux accepted the BPF filter")
	t.Log("Python runtime operations succeeded under seccomp")
	t.Log("Forbidden operations returned EPERM")
	t.Log("Python thread creation succeeded under seccomp")
}

const pythonSeccompIntegrationScript = `
import ctypes
import errno
import fcntl
import os
import socket
import sys
import threading

# ---------------------------------------------------------
# Load the BPF program before installing seccomp.
# ---------------------------------------------------------

with open(sys.argv[1], "rb") as f:
    bpf = f.read()

if not bpf or len(bpf) % 8 != 0:
    raise RuntimeError("Invalid BPF program length")

instruction_count = len(bpf) // 8

if instruction_count > 4096:
    raise RuntimeError("BPF instruction limit exceeded")


class SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_ushort),
        ("jt", ctypes.c_ubyte),
        ("jf", ctypes.c_ubyte),
        ("k", ctypes.c_uint),
    ]


class SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_ushort),
        ("filter", ctypes.POINTER(SockFilter)),
    ]


if ctypes.sizeof(SockFilter) != 8:
    raise RuntimeError("Unexpected sock_filter structure size")

FilterArray = SockFilter * instruction_count
filters = FilterArray.from_buffer_copy(bpf)

program = SockFprog(instruction_count, filters)

# ---------------------------------------------------------
# Configure libc before installing the filter.
# ---------------------------------------------------------

libc = ctypes.CDLL(None, use_errno=True)

libc.prctl.argtypes = [
    ctypes.c_int,
    ctypes.c_ulong,
    ctypes.c_void_p,
    ctypes.c_ulong,
    ctypes.c_ulong,
]
libc.prctl.restype = ctypes.c_int

libc.syscall.restype = ctypes.c_long

PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2

# ---------------------------------------------------------
# Install no_new_privs and the exported seccomp filter.
# ---------------------------------------------------------

result = libc.prctl(
    PR_SET_NO_NEW_PRIVS,
    1,
    None,
    0,
    0,
)

if result != 0:
    error = ctypes.get_errno()
    raise OSError(error, "PR_SET_NO_NEW_PRIVS failed")

result = libc.prctl(
    PR_SET_SECCOMP,
    SECCOMP_MODE_FILTER,
    ctypes.cast(ctypes.pointer(program), ctypes.c_void_p),
    0,
    0,
)

if result != 0:
    error = ctypes.get_errno()
    raise OSError(error, "PR_SET_SECCOMP failed")

# The calling thread now has the filter installed.
# All subsequent checks happen under seccomp.

# ---------------------------------------------------------
# Verify ordinary Python operations still work.
# ---------------------------------------------------------

assert os.getpid() > 0
assert os.getuid() >= 0
assert sum([1, 2, 3]) == 6

fd = os.open("/dev/null", os.O_RDONLY)

try:
    os.read(fd, 1)
finally:
    os.close(fd)

os.stat("/dev/null")

# ---------------------------------------------------------
# Verify permitted terminal ioctl condition.
# TCGETS2 should either succeed on a terminal or return
# ENOTTY on a non-terminal descriptor, not EPERM.
# ---------------------------------------------------------

TCGETS2 = 0x802C542A

try:
    fcntl.ioctl(0, TCGETS2, bytearray(44), True)
except OSError as exc:
    if exc.errno == errno.EPERM:
        raise AssertionError("Allowed TCGETS2 ioctl was denied")
    if exc.errno not in (errno.ENOTTY, errno.EINVAL):
        raise

# ---------------------------------------------------------
# Verify forbidden operations fail with EPERM.
# ---------------------------------------------------------

def expect_eperm(name, operation):
    try:
        operation()
    except OSError as exc:
        if exc.errno != errno.EPERM:
            raise AssertionError(
                f"{name}: expected EPERM, received {exc.errno}"
            ) from exc
    else:
        raise AssertionError(f"{name} unexpectedly succeeded")


def attempt_fork():
    pid = os.fork()

    if pid == 0:
        os._exit(0)

    raise AssertionError(
        f"fork unexpectedly succeeded; child PID was {pid}"
    )


def attempt_socket():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.close()


expect_eperm("socket", attempt_socket)
expect_eperm("fork", attempt_fork)

expect_eperm(
    "execve",
    lambda: os.execve("/usr/bin/true", ["true"], {}),
)

# ---------------------------------------------------------
# unshare(0) normally succeeds as a no-op.
# Therefore EPERM here demonstrates filter enforcement,
# rather than an ordinary missing capability.
# ---------------------------------------------------------

ctypes.set_errno(0)

result = libc.syscall(
    ctypes.c_long(272),  # __NR_unshare on x86_64
    ctypes.c_ulong(0),
)

error = ctypes.get_errno()

if result != -1 or error != errno.EPERM:
    raise AssertionError(
        f"unshare(0): expected EPERM, got result={result}, errno={error}"
    )

# ---------------------------------------------------------
# Verify Python can still create and join a thread.
#
# This exercises clone3 -> ENOSYS -> clone fallback,
# including the exact permitted clone flags.
# ---------------------------------------------------------

thread_results = []

def worker():
    thread_results.append(os.getpid())

thread = threading.Thread(
    target=worker,
    name="bytefence-seccomp-test",
)

thread.start()
thread.join(timeout=5)

if thread.is_alive():
    raise AssertionError("Python thread failed to terminate")

if thread_results != [os.getpid()]:
    raise AssertionError(
        f"Unexpected thread result: {thread_results}"
    )

print("BYTEFENCE_SECCOMP_INTEGRATION_OK", flush=True)
`
