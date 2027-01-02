//go:build linux

package rootfs

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/phenogrammer/bytefence/supervisor/internal/mounts"
)

const (
	runtimeMountIntegrationEnv    = "BYTEFENCE_RUNTIME_MOUNTS_INTEGRATION"
	runtimeMountIntegrationHelper = "BYTEFENCE_RUNTIME_MOUNTS_HELPER"
	runtimeMountHostMarkerEnv     = "BYTEFENCE_RUNTIME_HOST_MARKER"

	tmpfsFilesystemMagic = 0x01021994
	procFilesystemMagic  = 0x9fa0

	runtimeCopyUpMarker = "BYTEFENCE_RUNTIME_MOUNTS_COPYUP=passed\n"
	runtimeRootMarker   = "BYTEFENCE_RUNTIME_ROOT_MARKER=passed\n"
)

func TestRuntimeMountsIntegration(t *testing.T) {
	if os.Getenv(runtimeMountIntegrationEnv) != "1" {
		t.Skipf("set %s=1 to run the runtime-mount integration test", runtimeMountIntegrationEnv)
	}

	unsharePath, err := exec.LookPath("unshare")
	if err != nil {
		t.Fatalf("unshare utility not found: %v", err)
	}

	lowerDir := envOrDefault("BYTEFENCE_ROOTFS_LOWER", defaultLowerDir)
	executionsDir := envOrDefault("BYTEFENCE_ROOTFS_EXECUTIONS", defaultExecutionsDir)

	manager, err := NewManager(Config{LowerDir: lowerDir, ExecutionsDir: executionsDir})
	if err != nil {
		t.Fatalf("NewManager(): %v", err)
	}

	lowerStatus := filepath.Join(manager.lowerDir, "var/lib/dpkg/status")
	lowerOriginal, err := os.ReadFile(lowerStatus)
	if err != nil {
		t.Fatalf("read lower dpkg status: %v", err)
	}

	execution, err := manager.Create()
	if err != nil {
		t.Fatalf("create execution: %v", err)
	}
	defer func() {
		if err := execution.Cleanup(); err != nil {
			t.Errorf("cleanup execution: %v", err)
		}
	}()

	hostMarker := filepath.Join(execution.Directory(), "host-only-marker")
	if err := os.WriteFile(hostMarker, []byte("BYTEFENCE_HOST_ONLY=present\n"), 0600); err != nil {
		t.Fatalf("create host-only marker: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	helper := exec.CommandContext(ctx, unsharePath,
		"--user", "--map-auto", "--map-root-user", "--mount", "--pid", "--fork",
		"--propagation", "private", os.Args[0], "-test.run=^TestRuntimeMountsIntegrationHelper$", "-test.v",
	)
	helper.Env = append(os.Environ(),
		runtimeMountIntegrationHelper+"=1",
		"BYTEFENCE_ROOTFS_LOWER="+manager.lowerDir,
		"BYTEFENCE_ROOTFS_EXECUTIONS="+manager.executionsDir,
		"BYTEFENCE_ROOTFS_EXECUTION_ID="+execution.ID(),
		runtimeMountHostMarkerEnv+"="+hostMarker,
	)

	output, err := helper.CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			t.Fatalf("runtime-mount helper timed out: %v\n%s", ctx.Err(), output)
		}
		t.Fatalf("runtime-mount helper failed: %v\n%s", err, output)
	}

	t.Logf("runtime-mount helper output:\n%s", output)

	hostContents, err := os.ReadFile(hostMarker)
	if err != nil {
		t.Fatalf("host-only marker disappeared: %v", err)
	}
	if string(hostContents) != "BYTEFENCE_HOST_ONLY=present\n" {
		t.Fatalf("unexpected host marker contents: %q", hostContents)
	}

	lowerAfter, err := os.ReadFile(lowerStatus)
	if err != nil {
		t.Fatalf("read lower status after integration test: %v", err)
	}
	if !bytes.Equal(lowerOriginal, lowerAfter) {
		t.Fatal("runtime-mount execution modified the lower rootfs")
	}

	upperStatus := filepath.Join(execution.UpperDir(), "var/lib/dpkg/status")
	upperContents, err := os.ReadFile(upperStatus)
	if err != nil {
		t.Fatalf("read upper dpkg status: %v", err)
	}
	if !bytes.Contains(upperContents, []byte(runtimeCopyUpMarker)) {
		t.Fatal("runtime-mount copy-up marker not found in upper layer")
	}

	upperMarker := filepath.Join(execution.UpperDir(), "bytefence-runtime-root-marker")
	markerContents, err := os.ReadFile(upperMarker)
	if err != nil {
		t.Fatalf("read upper root marker: %v", err)
	}
	if string(markerContents) != runtimeRootMarker {
		t.Fatalf("unexpected root marker contents: %q", markerContents)
	}
}

func TestRuntimeMountsIntegrationHelper(t *testing.T) {
	if os.Getenv(runtimeMountIntegrationHelper) != "1" {
		t.Skip("helper process only")
	}

	if os.Getpid() != 1 {
		t.Fatalf("expected PID namespace init process, got PID %d", os.Getpid())
	}
	if os.Getuid() != 0 || os.Getgid() != 0 {
		t.Fatalf("expected namespace root, got UID/GID %d:%d", os.Getuid(), os.Getgid())
	}

	expectedMapping := []idMapEntry{{namespaceID: 0, hostID: 1000, size: 1}, {namespaceID: 1, hostID: 100000, size: 65535}}
	assertIDMap(t, "/proc/self/uid_map", expectedMapping)
	assertIDMap(t, "/proc/self/gid_map", expectedMapping)

	setgroups, err := os.ReadFile("/proc/self/setgroups")
	if err != nil {
		t.Fatalf("read setgroups policy: %v", err)
	}
	if strings.TrimSpace(string(setgroups)) != "allow" {
		t.Fatalf("unexpected setgroups policy: %q", strings.TrimSpace(string(setgroups)))
	}
	if err := syscall.Setgroups([]int{}); err != nil {
		t.Fatalf("clear supplementary groups: %v", err)
	}

	lowerDir := os.Getenv("BYTEFENCE_ROOTFS_LOWER")
	executionsDir := os.Getenv("BYTEFENCE_ROOTFS_EXECUTIONS")
	executionID := os.Getenv("BYTEFENCE_ROOTFS_EXECUTION_ID")
	hostMarker := os.Getenv(runtimeMountHostMarkerEnv)
	if hostMarker == "" {
		t.Fatal("host-only marker path is missing")
	}

	manager, err := NewManager(Config{LowerDir: lowerDir, ExecutionsDir: executionsDir})
	if err != nil {
		t.Fatalf("NewManager(): %v", err)
	}
	execution, err := manager.Open(executionID)
	if err != nil {
		t.Fatalf("Open(): %v", err)
	}
	if err := MakeMountsPrivate(); err != nil {
		t.Fatalf("MakeMountsPrivate(): %v", err)
	}
	if err := execution.Mount(); err != nil {
		t.Fatalf("OverlayFS Mount(): %v", err)
	}
	runtimeConfig := DefaultRuntimeMountConfig()
	runtimeConfig.WorkSizeBytes = 64 * 1024
	runtimeConfig.WorkInodes = 128
	runtimeConfig.TmpSizeBytes = 1 * 1024 * 1024
	runtimeConfig.TmpInodes = 32
	if err := execution.MountRuntime(runtimeConfig); err != nil {
		t.Fatalf("MountRuntime(): %v", err)
	}
	if err := execution.PivotRoot(); err != nil {
		t.Fatalf("PivotRoot(): %v", err)
	}

	// Finish trusted OverlayFS writes before making the root read-only.
	status, err := os.OpenFile("/var/lib/dpkg/status", os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatalf("open dpkg status before root remount: %v", err)
	}
	if _, err := status.WriteString("\n" + runtimeCopyUpMarker); err != nil {
		_ = status.Close()
		t.Fatalf("write dpkg status before root remount: %v", err)
	}
	if err := status.Close(); err != nil {
		t.Fatalf("close dpkg status before root remount: %v", err)
	}
	if err := os.WriteFile("/bytefence-runtime-root-marker", []byte(runtimeRootMarker), 0644); err != nil {
		t.Fatalf("create root marker before root remount: %v", err)
	}

	if err := mounts.MakeRootReadOnly(); err != nil {
		t.Fatalf("MakeRootReadOnly(): %v", err)
	}

	// PID 1 has namespace-root privileges, so EROFS confirms that the
	// mount itself is read-only rather than merely permission-denied.
	readOnlyProbe := "/bytefence-root-readonly-probe"
	if err := os.WriteFile(readOnlyProbe, []byte("must-not-exist"), 0600); !errors.Is(err, syscall.EROFS) {
		t.Fatalf("write to read-only root error = %v, want EROFS", err)
	}
	if _, err := os.Lstat(readOnlyProbe); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only root probe unexpectedly exists: %v", err)
	}

	rootInfo, err := os.Stat("/")
	if err != nil {
		t.Fatalf("stat sandbox root: %v", err)
	}

	rootMode := rootInfo.Mode().Perm()

	if rootMode&0005 != 0005 {
		t.Fatalf(
			"sandbox root does not allow unprivileged traversal: mode=%04o",
			rootMode,
		)
	}

	t.Logf("sandbox root permissions: %04o", rootMode)

	workingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd() after PivotRoot: %v", err)
	}
	if workingDirectory != "/" {
		t.Fatalf("working directory = %q, want /", workingDirectory)
	}
	if _, err := os.Lstat("/" + oldRootMountDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old-root mountpoint remains accessible: %v", err)
	}

	assertFilesystemType(t, "/", overlayFilesystemMagic)
	assertFilesystemType(t, "/proc", procFilesystemMagic)
	assertFilesystemType(t, "/dev", tmpfsFilesystemMagic)
	assertFilesystemType(t, "/tmp", tmpfsFilesystemMagic)
	assertFilesystemType(t, "/work", tmpfsFilesystemMagic)
	assertFilesystemType(t, "/run", tmpfsFilesystemMagic)
	assertFilesystemType(t, "/dev/shm", tmpfsFilesystemMagic)

	assertMountOptions(t, "/", []string{"ro", "nosuid", "nodev"}, []string{"rw", "noexec"})
	assertMountOptions(t, "/proc", []string{"ro", "nosuid", "nodev", "noexec"}, nil)
	assertMountOptions(t, "/dev", []string{"nosuid", "noexec"}, []string{"nodev"})
	for _, device := range []string{"/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"} {
		assertMountOptions(t, device, []string{"nosuid", "noexec"}, []string{"nodev"})
	}
	for _, path := range []string{"/tmp", "/work", "/run", "/dev/shm"} {
		assertMountOptions(t, path, []string{"rw", "nosuid", "nodev", "noexec"}, nil)
	}

	assertDirectoryMetadata(t, "/dev", 0755, 0, 0)
	assertDirectoryMetadata(t, "/tmp", 01777, 0, 0)
	assertDirectoryMetadata(t, "/work", 0700, 65534, 65534)
	assertDirectoryMetadata(t, "/run", 0755, 0, 0)
	assertDirectoryMetadata(t, "/dev/shm", 01777, 0, 0)

	procStatus, err := os.ReadFile("/proc/1/status")
	if err != nil {
		t.Fatalf("read /proc/1/status: %v", err)
	}
	if !bytes.Contains(procStatus, []byte("Pid:\t1")) {
		t.Fatal("/proc/1/status does not describe PID 1")
	}

	for _, device := range []string{"/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"} {
		info, err := os.Stat(device)
		if err != nil {
			t.Fatalf("stat %s: %v", device, err)
		}
		if info.Mode()&os.ModeDevice == 0 || info.Mode()&os.ModeCharDevice == 0 {
			t.Fatalf("%s is not a character device", device)
		}
	}

	null, err := os.OpenFile("/dev/null", os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open /dev/null: %v", err)
	}
	if _, err := null.Write([]byte("BYTEFENCE_NULL_TEST")); err != nil {
		_ = null.Close()
		t.Fatalf("write /dev/null: %v", err)
	}
	if err := null.Close(); err != nil {
		t.Fatalf("close /dev/null: %v", err)
	}

	zero, err := os.Open("/dev/zero")
	if err != nil {
		t.Fatalf("open /dev/zero: %v", err)
	}
	zeroBuffer := make([]byte, 16)
	if _, err := io.ReadFull(zero, zeroBuffer); err != nil {
		_ = zero.Close()
		t.Fatalf("read /dev/zero: %v", err)
	}
	_ = zero.Close()
	for _, value := range zeroBuffer {
		if value != 0 {
			t.Fatal("/dev/zero returned a non-zero byte")
		}
	}

	for _, link := range []string{"/dev/fd", "/dev/stdin", "/dev/stdout", "/dev/stderr"} {
		if _, err := os.Readlink(link); err != nil {
			t.Fatalf("readlink %s: %v", link, err)
		}
	}
	if _, err := os.Stat(hostMarker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("host-only marker is accessible after PivotRoot: %v", err)
	}

	pythonScript := `
import os
import errno
import stat
assert os.getuid() == 65534, os.getuid()
assert os.getgid() == 65534, os.getgid()
assert os.getgroups() == [], os.getgroups()
with open("/work/bytefence-work-test", "w") as f: f.write("work-ok")
with open("/tmp/bytefence-tmp-test", "w") as f: f.write("tmp-ok")

# Verify the /work byte ceiling is enforced by tmpfs.
byte_path = "/work/bytefence-byte-limit-probe"
fd = os.open(byte_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
byte_limit_hit = False
try:
    while True:
        os.write(fd, b"x" * 4096)
except OSError as exc:
    assert exc.errno == errno.ENOSPC, (exc.errno, str(exc))
    byte_limit_hit = True
finally:
    os.close(fd)
assert byte_limit_hit, 'tmpfs byte limit was not enforced'
print("BYTEFENCE_TMPFS_BYTE_LIMIT_OK")

# Verify the /tmp inode ceiling is enforced independently.
inode_limit_hit = False
created_files = 0
for index in range(256):
    inode_path = f"/tmp/bytefence-inode-{index}"
    try:
        inode_fd = os.open(
            inode_path,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY,
            0o600,
        )
    except OSError as exc:
        assert exc.errno == errno.ENOSPC, (exc.errno, str(exc))
        inode_limit_hit = True
        break
    else:
        os.close(inode_fd)
        created_files += 1
assert created_files > 0, 'inode test could not create any files'
assert inode_limit_hit, 'tmpfs inode limit was not enforced'
print("BYTEFENCE_TMPFS_INODE_LIMIT_OK")
with open("/dev/shm/bytefence-shm-test", "w") as f: f.write("shm-ok")
with open("/dev/null", "wb") as f: f.write(b"discard")
with open("/dev/zero", "rb") as f: assert f.read(16) == bytes(16)
with open("/dev/urandom", "rb") as f: assert len(f.read(16)) == 16
try:
    os.mknod("/dev/bytefence-unapproved-device", stat.S_IFCHR | 0o600, os.makedev(1, 3))
except PermissionError:
    pass
else:
    raise AssertionError("unprivileged process created a device node")
print("UNPRIVILEGED RUNTIME TEST: PASSED")
`

	python := exec.Command("/usr/bin/python3.14", "-c", pythonScript)
	python.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}}
	pythonOutput, err := python.CombinedOutput()
	if err != nil {
		t.Fatalf("unprivileged Python test failed: %v\n%s", err, pythonOutput)
	}
	t.Logf("unprivileged Python output:\n%s", pythonOutput)

}

func assertFilesystemType(t *testing.T, path string, expected uint64) {
	t.Helper()
	var filesystem syscall.Statfs_t
	if err := syscall.Statfs(path, &filesystem); err != nil {
		t.Fatalf("Statfs(%s): %v", path, err)
	}
	actual := uint64(filesystem.Type)
	if actual != expected {
		t.Fatalf("filesystem type for %s = %#x, want %#x", path, actual, expected)
	}
}

func assertMountOptions(t *testing.T, target string, required []string, forbidden []string) {
	t.Helper()
	options, err := readMountOptions(target)
	if err != nil {
		t.Fatalf("read mount options for %s: %v", target, err)
	}
	for _, option := range required {
		if !options[option] {
			t.Errorf("mount %s missing required option %q", target, option)
		}
	}
	for _, option := range forbidden {
		if options[option] {
			t.Errorf("mount %s has forbidden option %q", target, option)
		}
	}
}

func readMountOptions(target string) (map[string]bool, error) {
	file, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		sections := strings.SplitN(scanner.Text(), " - ", 2)
		if len(sections) != 2 {
			continue
		}
		fields := strings.Fields(sections[0])
		if len(fields) < 6 || fields[4] != target {
			continue
		}
		options := make(map[string]bool)
		for _, option := range strings.Split(fields[5], ",") {
			options[option] = true
		}
		return options, nil
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("mountpoint %q not found", target)
}

func assertDirectoryMetadata(t *testing.T, path string, expectedMode uint32, expectedUID uint32, expectedGID uint32) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%s): %v", path, err)
	}
	if !info.IsDir() {
		t.Fatalf("%s is not a directory", path)
	}
	actualMode := uint32(info.Mode().Perm())
	if info.Mode()&os.ModeSticky != 0 {
		actualMode |= 01000
	}
	if actualMode != expectedMode {
		t.Errorf("%s mode = %04o, want %04o", path, actualMode, expectedMode)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("could not inspect ownership of %s", path)
	}
	if stat.Uid != expectedUID || stat.Gid != expectedGID {
		t.Errorf("%s ownership = %d:%d, want %d:%d", path, stat.Uid, stat.Gid, expectedUID, expectedGID)
	}
}
