//go:build linux && amd64

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/phenogrammer/bytefence/supervisor/internal/execution"
	"github.com/phenogrammer/bytefence/supervisor/internal/security"
)

const pythonSeccompVerificationScript = `
import ctypes
import errno
import hashlib
import json
import math
import os
import socket
import sqlite3
import ssl
import threading

# ---------------------------------------------------------
# Verify the privilege transition before loading seccomp.
# ---------------------------------------------------------

def read_status():
    result = {}
    with open("/proc/self/status", encoding="ascii") as status:
        for line in status:
            if ":" in line:
                name, value = line.split(":", 1)
                result[name] = value.strip()
    return result

status = read_status()

expected_ids = ["65534"] * 4

for name in ("Uid", "Gid"):
    if status.get(name, "").split() != expected_ids:
        raise RuntimeError("Incorrect " + name + " values")

if status.get("Groups", "").split():
    raise RuntimeError("Supplementary groups are not empty")

for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
    if int(status.get(name, "-1"), 16) != 0:
        raise RuntimeError(name + " is not zero")

if status.get("NoNewPrivs") != "1":
    raise RuntimeError("no_new_privs is not enabled")

if threading.active_count() != 1:
    raise RuntimeError("Python must be single-threaded before seccomp installation")

print("BYTEFENCE_PRIVILEGE_DROP_OK", flush=True)

# ---------------------------------------------------------
# Read the trusted BPF filter from inherited FD 3.
# ---------------------------------------------------------

with os.fdopen(3, "rb", closefd=True) as filter_file:
    bpf = filter_file.read()

if not bpf or len(bpf) % 8 != 0:
    raise RuntimeError("Invalid exported BPF program length")

instruction_count = len(bpf) // 8

if instruction_count > 4096:
    raise RuntimeError("BPF instruction limit exceeded")

# ---------------------------------------------------------
# Define Linux classic-BPF structures for amd64.
# ---------------------------------------------------------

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
# Load the filter using PR_SET_SECCOMP.
#
# setpriv has already set PR_SET_NO_NEW_PRIVS.
# All required native modules are loaded before this point.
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

if status.get("NoNewPrivs") != "1":
    raise RuntimeError("NoNewPrivs verification failed")

PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2

before_filter_count = int(status.get("Seccomp_filters", "0"))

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

# ---------------------------------------------------------
# Verify that the kernel installed the filter.
# ---------------------------------------------------------

status = read_status()

if status.get("Seccomp") != "2":
    raise RuntimeError("Kernel does not report seccomp filter mode")

after_filter_count = int(status.get("Seccomp_filters", "0"))

if after_filter_count <= before_filter_count:
    raise RuntimeError("Seccomp filter count did not increase")

print("BYTEFENCE_SECCOMP_INSTALL_OK", flush=True)

# ---------------------------------------------------------
# Verify normal Python operations under seccomp.
# ---------------------------------------------------------

assert math.sqrt(144) == 12
assert json.loads(json.dumps({"bytefence": True}))["bytefence"]
assert hashlib.sha256(b"bytefence").hexdigest()

database = sqlite3.connect(":memory:")
database.execute("CREATE TABLE checks (value INTEGER)")
database.execute("INSERT INTO checks VALUES (42)")
assert database.execute("SELECT value FROM checks").fetchone() == (42,)
database.close()

context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
assert context is not None

os.stat("/dev/null")

workspace_file = "/work/.bytefence-seccomp-check"

with open(workspace_file, "w", encoding="ascii") as f:
    f.write("seccomp-runtime-ok")

with open(workspace_file, encoding="ascii") as f:
    assert f.read() == "seccomp-runtime-ok"

os.unlink(workspace_file)

# ---------------------------------------------------------
# Verify forbidden operations return EPERM.
# ---------------------------------------------------------

def expect_eperm(name, operation):
    try:
        operation()
    except OSError as exc:
        if exc.errno != errno.EPERM:
            raise AssertionError(
                name + ": expected EPERM, received " + str(exc.errno)
            ) from exc
    else:
        raise AssertionError(name + " unexpectedly succeeded")


expect_eperm(
    "socket",
    lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM),
)

def attempt_fork():
    pid = os.fork()

    if pid == 0:
        os._exit(0)

    os.waitpid(pid, 0)

expect_eperm("fork", attempt_fork)

# unshare(0) is normally a successful no-op.
# EPERM here verifies that seccomp blocks the syscall.
libc.syscall.restype = ctypes.c_long
ctypes.set_errno(0)

result = libc.syscall(
    ctypes.c_long(272),
    ctypes.c_ulong(0),
)

error = ctypes.get_errno()

if result != -1 or error != errno.EPERM:
    raise AssertionError(
        "unshare(0): expected EPERM, got result="
        + str(result)
        + ", errno="
        + str(error)
    )

# ---------------------------------------------------------
# Verify execve denial.
#
# This must be the final test: an unexpected successful
# execve would replace this Python process.
# ---------------------------------------------------------

expect_eperm(
    "execve",
    lambda: os.execve("/usr/bin/true", ["true"], {}),
)

# ---------------------------------------------------------
# Verify Python pthread creation under the installed filter.
#
# This tests clone3 -> ENOSYS -> restricted clone fallback.
# ---------------------------------------------------------

thread_results = []

def worker():
    thread_results.append(os.getpid())

thread = threading.Thread(
    target=worker,
    name="bytefence-seccomp-check",
)

thread.start()
thread.join(timeout=5)

if thread.is_alive():
    raise RuntimeError("Python thread did not terminate")

if thread_results != [os.getpid()]:
    raise RuntimeError("Unexpected Python thread result")

print("BYTEFENCE_SECCOMP_ENFORCEMENT_OK", flush=True)
`

// verifySeccompBootstrap runs the actual Python interpreter from the
// pivoted rootfs, reduces its privileges, installs the exported BPF filter,
// and tests runtime and forbidden syscall behavior.
//
// The BPF program is passed through an inherited pipe descriptor.
// No submitted source code is accepted by this function.
func verifySeccompBootstrap() error {
	program, err := security.BuildPythonFilterBPF()
	if err != nil {
		return fmt.Errorf("build Python seccomp filter: %w", err)
	}

	reader, writer, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("create seccomp filter pipe: %w", err)
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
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
		pythonSeccompVerificationScript,
	)

	// ExtraFiles maps the read descriptor to FD 3 in setpriv.
	// It remains inherited by Python when setpriv execs the interpreter.
	cmd.ExtraFiles = []*os.File{reader}

	cmd.Dir = "/work"
	cmd.Env = []string{
		"HOME=/work",
		"PATH=/usr/bin:/bin",
		"LANG=C",
		"LC_ALL=C",
		"TMPDIR=/tmp",
		"PYTHONDONTWRITEBYTECODE=1",
	}

	var stdout bytes.Buffer
	var stderr bytes.Buffer

	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		_ = reader.Close()
		_ = writer.Close()
		return fmt.Errorf("start seccomp verification process: %w", err)
	}

	// The child owns its duplicated FD 3 now.
	_ = reader.Close()

	writeResult := make(chan error, 1)

	go func() {
		writeErr := writeAllToFile(writer, program)
		closeErr := writer.Close()
		writeResult <- errors.Join(writeErr, closeErr)
	}()

	waitErr := cmd.Wait()
	writeErr := <-writeResult

	if waitErr != nil {
		return fmt.Errorf(
			"seccomp verification process failed: %w; stdout: %s; stderr: %s",
			waitErr,
			stdout.String(),
			stderr.String(),
		)
	}

	if writeErr != nil {
		return fmt.Errorf("deliver seccomp BPF program: %w", writeErr)
	}

	output := stdout.String()

	requiredMarkers := []string{
		"BYTEFENCE_PRIVILEGE_DROP_OK",
		"BYTEFENCE_SECCOMP_INSTALL_OK",
		"BYTEFENCE_SECCOMP_ENFORCEMENT_OK",
	}

	for _, marker := range requiredMarkers {
		if !strings.Contains(output, marker) {
			return fmt.Errorf(
				"seccomp verification marker %q missing; stdout: %s; stderr: %s",
				marker,
				output,
				stderr.String(),
			)
		}
	}

	if stderr.Len() != 0 {
		return fmt.Errorf(
			"seccomp verification wrote unexpected stderr: %s",
			stderr.String(),
		)
	}

	fmt.Fprint(os.Stdout, output)

	return nil
}

func writeAllToFile(file *os.File, data []byte) error {
	for len(data) > 0 {
		n, err := file.Write(data)
		if err != nil {
			return err
		}

		if n <= 0 || n > len(data) {
			return io.ErrShortWrite
		}

		data = data[n:]
	}

	return nil
}

// Maximum source size: 100,000 Unicode code points can require up to
// 400,000 bytes in UTF-8.
const maxPythonSourceBytes = 400_000

// pythonExecutionBootstrapScript reads the trusted BPF and submitted source
// from inherited descriptors, installs seccomp, and only then executes source.
//
// FD 3: seccomp BPF
// FD 4: submitted Python source
const pythonExecutionBootstrapScript = `
import ctypes
import errno
import hashlib
import json
import math
import os
import socket
import sqlite3
import ssl
import sys
import threading

MAX_SOURCE_BYTES = 400000
MAX_BPF_BYTES = 4096 * 8


def read_bounded_fd(fd, maximum):
    chunks = []
    total = 0

    with os.fdopen(fd, "rb", closefd=True) as stream:
        while True:
            chunk = stream.read(min(65536, maximum + 1 - total))

            if not chunk:
                break

            total += len(chunk)

            if total > maximum:
                raise RuntimeError(
                    "Input descriptor exceeds its permitted size"
                )

            chunks.append(chunk)

    return b"".join(chunks)


# ---------------------------------------------------------
# Read both trusted and untrusted inputs before seccomp.
# Both descriptors are closed by read_bounded_fd().
# ---------------------------------------------------------

bpf = read_bounded_fd(3, MAX_BPF_BYTES)
source_bytes = read_bounded_fd(4, MAX_SOURCE_BYTES)

if not bpf or len(bpf) % 8 != 0:
    raise RuntimeError("Invalid seccomp BPF program")

instruction_count = len(bpf) // 8

if instruction_count > 4096:
    raise RuntimeError("Seccomp BPF instruction limit exceeded")

source = source_bytes.decode("utf-8", "strict")

if not source.strip():
    raise RuntimeError("Python source cannot be empty")

if len(source) > 100000:
    raise RuntimeError("Python source exceeds 100,000 Unicode code points")


# ---------------------------------------------------------
# Verify credentials and capabilities before installing
# the filter.
# ---------------------------------------------------------

def read_status():
    result = {}

    with open("/proc/self/status", encoding="ascii") as status_file:
        for line in status_file:
            if ":" in line:
                name, value = line.split(":", 1)
                result[name] = value.strip()

    return result


status = read_status()

expected_ids = ["65534"] * 4

for name in ("Uid", "Gid"):
    if status.get(name, "").split() != expected_ids:
        raise RuntimeError("Incorrect " + name + " values")

if status.get("Groups", "").split():
    raise RuntimeError("Supplementary groups are not empty")

for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
    value = status.get(name)

    if value is None or int(value, 16) != 0:
        raise RuntimeError(name + " is not zero")

if status.get("NoNewPrivs") != "1":
    raise RuntimeError("no_new_privs is not enabled")

if threading.active_count() != 1:
    raise RuntimeError("Python must be single-threaded before seccomp")

print("BYTEFENCE_PRIVILEGE_DROP_OK", flush=True)


# ---------------------------------------------------------
# Build the classic-BPF structures for Linux amd64.
# ---------------------------------------------------------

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
# Install seccomp.
# setpriv has already enabled no_new_privs.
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

PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2

before_count = int(status.get("Seccomp_filters", "0"))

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

status = read_status()

if status.get("Seccomp") != "2":
    raise RuntimeError("Kernel does not report seccomp filter mode")

after_count = int(status.get("Seccomp_filters", "0"))

if after_count <= before_count:
    raise RuntimeError("Seccomp filter count did not increase")

print("BYTEFENCE_SECCOMP_INSTALL_OK", flush=True)


# ---------------------------------------------------------
# Test ordinary runtime functionality after seccomp.
# ---------------------------------------------------------

assert math.sqrt(144) == 12
assert json.loads(json.dumps({"bytefence": True}))["bytefence"]
assert hashlib.sha256(b"bytefence").hexdigest()

database = sqlite3.connect(":memory:")
database.execute("CREATE TABLE checks (value INTEGER)")
database.execute("INSERT INTO checks VALUES (42)")
assert database.execute(
    "SELECT value FROM checks"
).fetchone() == (42,)
database.close()

context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
assert context is not None

os.stat("/dev/null")


# ---------------------------------------------------------
# Verify that dangerous operations are denied.
# ---------------------------------------------------------

def expect_eperm(name, operation):
    try:
        operation()
    except OSError as exc:
        if exc.errno != errno.EPERM:
            raise AssertionError(
                name + ": expected EPERM, received " + str(exc.errno)
            ) from exc
    else:
        raise AssertionError(name + " unexpectedly succeeded")


expect_eperm(
    "socket",
    lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM),
)


def attempt_fork():
    pid = os.fork()

    if pid == 0:
        os._exit(0)

    os.waitpid(pid, 0)


expect_eperm("fork", attempt_fork)

# unshare(0) is normally a successful no-op.
libc.syscall.restype = ctypes.c_long
ctypes.set_errno(0)

result = libc.syscall(
    ctypes.c_long(272),
    ctypes.c_ulong(0),
)

error = ctypes.get_errno()

if result != -1 or error != errno.EPERM:
    raise AssertionError(
        "unshare(0): expected EPERM, got result="
        + str(result)
        + ", errno="
        + str(error)
    )

# execve must be denied. An unexpected success would replace Python.
expect_eperm(
    "execve",
    lambda: os.execve("/usr/bin/true", ["true"], {}),
)


# ---------------------------------------------------------
# Verify permitted Python thread creation.
# ---------------------------------------------------------

thread_results = []

def worker():
    thread_results.append(os.getpid())


thread = threading.Thread(
    target=worker,
    name="bytefence-user-runtime",
)

thread.start()
thread.join(timeout=5)

if thread.is_alive():
    raise RuntimeError("Python thread failed to terminate")

if thread_results != [os.getpid()]:
    raise RuntimeError("Unexpected Python thread result")

print("BYTEFENCE_SECCOMP_ENFORCEMENT_OK", flush=True)

# Notify trusted PID 1 that all security checks passed.
# FD 5 is a private bootstrap status pipe, closed before user code runs.
os.write(5, b"BYTEFENCE_BOOTSTRAP_READY\n")
os.close(5)


# ---------------------------------------------------------
# Remove every non-standard descriptor before user execution.
# Linux amd64 __NR_close_range is 436.
# ---------------------------------------------------------

SYS_close_range = 436
ctypes.set_errno(0)
libc.syscall.restype = ctypes.c_long

close_result = libc.syscall(
    ctypes.c_long(SYS_close_range),
    ctypes.c_ulong(3),
    ctypes.c_ulong(0xFFFFFFFF),
    ctypes.c_ulong(0),
)

close_error = ctypes.get_errno()

if close_result != 0:
    raise OSError(close_error, "close_range failed")

# Verify standard streams remain available.
for fd in (0, 1, 2):
    os.fstat(fd)

# Verify there are no other open descriptors.
unexpected_fds = []

for entry in os.listdir("/proc/self/fd"):
    if not entry.isdigit():
        continue

    fd = int(entry)

    try:
        os.fstat(fd)
    except OSError as exc:
        if exc.errno != errno.EBADF:
            raise
    else:
        if fd > 2:
            unexpected_fds.append(fd)

if unexpected_fds:
    raise RuntimeError(
        "unexpected descriptors remain open: " + repr(unexpected_fds)
    )

print("BYTEFENCE_BOOTSTRAP_FDS_CLOSED", flush=True)


# ---------------------------------------------------------
# Only now compile and execute submitted Python source.
# ---------------------------------------------------------

namespace = {
    "__name__": "__main__",
    "__file__": "<bytefence>",
    "__package__": None,
}

compiled = compile(source, "<bytefence>", "exec")

print("BYTEFENCE_USER_SOURCE_STARTED", flush=True)

exec(compiled, namespace, namespace)

print("BYTEFENCE_USER_SOURCE_COMPLETED", flush=True)
`

// runPythonSourceWithSeccomp executes submitted Python source after installing
// the seccomp filter. It returns the actual Python process exit code.
//
// Descriptor arrangement in the Python process:
//
//	FD 3: BPF
//	FD 4: submitted source
//	FD 5: trusted bootstrap status pipe
//
// User stdout/stderr are inherited from the internal init process, allowing
// the outer runner to enforce bounded capture.
func runPythonSourceWithSeccomp(source *os.File) (int, error) {
	if source == nil {
		return -1, errors.New("Python source descriptor is nil")
	}

	if err := execution.ValidateSealedSource(source); err != nil {
		_ = source.Close()
		return -1, fmt.Errorf(
			"validate sealed Python source descriptor: %w",
			err,
		)
	}

	program, err := security.BuildPythonFilterBPF()
	if err != nil {
		_ = source.Close()
		return -1, fmt.Errorf("build Python seccomp filter: %w", err)
	}

	reader, writer, err := os.Pipe()
	if err != nil {
		_ = source.Close()
		return -1, fmt.Errorf("create BPF pipe: %w", err)
	}

	statusReader, statusWriter, err := os.Pipe()
	if err != nil {
		_ = reader.Close()
		_ = writer.Close()
		_ = source.Close()
		return -1, fmt.Errorf("create bootstrap status pipe: %w", err)
	}

	cmd := exec.Command(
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
		pythonExecutionBootstrapScript,
	)

	cmd.ExtraFiles = []*os.File{
		reader,       // FD 3: BPF
		source,       // FD 4: source
		statusWriter, // FD 5: bootstrap status
	}

	cmd.Dir = "/work"
	cmd.Env = []string{
		"HOME=/work",
		"PATH=/usr/bin:/bin",
		"LANG=C",
		"LC_ALL=C",
		"TMPDIR=/tmp",
		"PYTHONDONTWRITEBYTECODE=1",
	}

	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		_ = reader.Close()
		_ = writer.Close()
		_ = source.Close()
		_ = statusReader.Close()
		_ = statusWriter.Close()
		return -1, fmt.Errorf("start Python execution process: %w", err)
	}

	// The child owns duplicated copies of all three descriptors.
	_ = reader.Close()
	_ = statusWriter.Close()

	if err := source.Close(); err != nil {
		_ = writer.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = statusReader.Close()
		return -1, fmt.Errorf("close parent source descriptor: %w", err)
	}

	writeErr := writeAllToFile(writer, program)
	closeErr := writer.Close()

	if err := errors.Join(writeErr, closeErr); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = statusReader.Close()
		return -1, fmt.Errorf("deliver BPF filter: %w", err)
	}

	waitErr := cmd.Wait()

	statusData, statusErr := io.ReadAll(statusReader)
	closeStatusErr := statusReader.Close()

	if err := errors.Join(statusErr, closeStatusErr); err != nil {
		return -1, fmt.Errorf("read bootstrap status: %w", err)
	}

	if !bytes.Contains(
		statusData,
		[]byte("BYTEFENCE_BOOTSTRAP_READY\n"),
	) {
		return -1, fmt.Errorf(
			"Python bootstrap did not reach its ready state; exit error: %v; status: %q",
			waitErr,
			statusData,
		)
	}

	// Once the trusted bootstrap has reached READY, a nonzero Python
	// exit status represents the submitted program's outcome.
	if waitErr != nil {
		var exitErr *exec.ExitError

		if !errors.As(waitErr, &exitErr) {
			return -1, fmt.Errorf("wait for Python execution: %w", waitErr)
		}

		return seccompChildExitCode(cmd), nil
	}

	return 0, nil
}

func seccompChildExitCode(cmd *exec.Cmd) int {
	if cmd == nil || cmd.ProcessState == nil {
		return 1
	}

	if code := cmd.ProcessState.ExitCode(); code >= 0 {
		return code
	}

	if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok {
		if status.Signaled() {
			return 128 + int(status.Signal())
		}
	}

	return 1
}
