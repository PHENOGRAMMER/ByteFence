//go:build linux

package rootfs

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	pivotIntegrationEnabledEnv = "BYTEFENCE_PIVOT_INTEGRATION"
	pivotIntegrationHelperEnv  = "BYTEFENCE_PIVOT_HELPER"

	pivotHostMarkerEnv = "BYTEFENCE_PIVOT_HOST_MARKER"

	pivotMarkerContent = "BYTEFENCE_PIVOT_MARKER=passed\n"
)

func TestPivotRootIntegration(t *testing.T) {
	if os.Getenv(pivotIntegrationEnabledEnv) != "1" {
		t.Skipf(
			"set %s=1 to run the pivot-root integration test",
			pivotIntegrationEnabledEnv,
		)
	}

	unsharePath, err := exec.LookPath("unshare")
	if err != nil {
		t.Fatalf("unshare utility not found: %v", err)
	}

	lowerDir := envOrDefault(
		"BYTEFENCE_ROOTFS_LOWER",
		defaultLowerDir,
	)

	executionsDir := envOrDefault(
		"BYTEFENCE_ROOTFS_EXECUTIONS",
		defaultExecutionsDir,
	)

	manager, err := NewManager(Config{
		LowerDir:      lowerDir,
		ExecutionsDir: executionsDir,
	})
	if err != nil {
		t.Fatalf("NewManager(): %v", err)
	}

	lowerStatus := filepath.Join(
		manager.lowerDir,
		"var/lib/dpkg/status",
	)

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

	// This file is outside the merged filesystem. Its absolute host path
	// should not resolve inside the sandbox after pivot_root.
	hostMarker := filepath.Join(
		execution.Directory(),
		"host-only-marker",
	)

	if err := os.WriteFile(
		hostMarker,
		[]byte(pivotMarkerContent),
		0600,
	); err != nil {
		t.Fatalf("create host-only marker: %v", err)
	}

	relativeHostMarker, err := filepath.Rel("/", hostMarker)
	if err != nil {
		t.Fatal(err)
	}

	insideLower := filepath.Join(
		manager.lowerDir,
		relativeHostMarker,
	)

	if _, err := os.Lstat(insideLower); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(
			"host marker path already exists in lower rootfs: %v",
			err,
		)
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		25*time.Second,
	)
	defer cancel()

	helper := exec.CommandContext(
		ctx,
		unsharePath,
		"--user",
		"--map-auto",
		"--map-root-user",
		"--mount",
		"--propagation",
		"private",
		os.Args[0],
		"-test.run=^TestPivotRootIntegrationHelper$",
	)

	helper.Env = append(
		os.Environ(),
		pivotIntegrationHelperEnv+"=1",
		"BYTEFENCE_ROOTFS_LOWER="+manager.lowerDir,
		"BYTEFENCE_ROOTFS_EXECUTIONS="+manager.executionsDir,
		"BYTEFENCE_ROOTFS_EXECUTION_ID="+execution.ID(),
		pivotHostMarkerEnv+"="+hostMarker,
	)

	output, err := helper.CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			t.Fatalf(
				"pivot-root helper timed out: %v\n%s",
				ctx.Err(),
				output,
			)
		}

		t.Fatalf("pivot-root helper failed: %v\n%s", err, output)
	}

	t.Logf("pivot-root helper output:\n%s", output)

	// The marker must remain in the host-side execution workspace.
	hostContents, err := os.ReadFile(hostMarker)
	if err != nil {
		t.Fatalf("host-only marker disappeared: %v", err)
	}

	if string(hostContents) != pivotMarkerContent {
		t.Fatalf("unexpected host marker contents: %q", hostContents)
	}

	// The modified dpkg file must exist in the OverlayFS upper layer.
	upperStatus := filepath.Join(
		execution.UpperDir(),
		"var/lib/dpkg/status",
	)

	upperContents, err := os.ReadFile(upperStatus)
	if err != nil {
		t.Fatalf("read upper dpkg status: %v", err)
	}

	if !bytes.Contains(
		upperContents,
		[]byte("BYTEFENCE_PIVOT_ROOT_COPYUP=passed"),
	) {
		t.Fatal("pivot-root copy-up marker not found in upper layer")
	}

	// The new root-level marker must also be in the upper layer.
	upperMarker := filepath.Join(
		execution.UpperDir(),
		"bytefence-pivot-marker",
	)

	markerContents, err := os.ReadFile(upperMarker)
	if err != nil {
		t.Fatalf("read upper root marker: %v", err)
	}

	if string(markerContents) != pivotMarkerContent {
		t.Fatalf("unexpected upper marker contents: %q", markerContents)
	}

	// The original lower filesystem must remain unchanged.
	lowerAfter, err := os.ReadFile(lowerStatus)
	if err != nil {
		t.Fatalf("read lower dpkg status after pivot: %v", err)
	}

	if !bytes.Equal(lowerOriginal, lowerAfter) {
		t.Fatal("pivot-root execution modified the lower filesystem")
	}

	t.Log(
		"pivot_root, old-root detachment, pathname isolation, " +
			"OverlayFS writes, and lower-layer preservation verified",
	)
}

func TestPivotRootIntegrationHelper(t *testing.T) {
	if os.Getenv(pivotIntegrationHelperEnv) != "1" {
		t.Skip("helper process only")
	}

	if os.Getuid() != 0 || os.Getgid() != 0 {
		t.Fatalf(
			"expected namespace root, got UID/GID %d:%d",
			os.Getuid(), os.Getgid(),
		)
	}

	expectedMapping := []idMapEntry{
		{namespaceID: 0, hostID: 1000, size: 1},
		{namespaceID: 1, hostID: 100000, size: 65535},
	}

	assertIDMap(t, "/proc/self/uid_map", expectedMapping)
	assertIDMap(t, "/proc/self/gid_map", expectedMapping)

	setgroups, err := os.ReadFile("/proc/self/setgroups")
	if err != nil {
		t.Fatalf("read setgroups: %v", err)
	}

	if strings.TrimSpace(string(setgroups)) != "allow" {
		t.Fatalf(
			"unexpected setgroups policy: %q",
			strings.TrimSpace(string(setgroups)),
		)
	}

	// The trusted bootstrap clears supplementary groups before dropping
	// CAP_SETGID and installing the final seccomp policy.
	if err := syscall.Setgroups([]int{}); err != nil {
		t.Fatalf("clear supplementary groups: %v", err)
	}

	groups, err := syscall.Getgroups()
	if err != nil {
		t.Fatalf("read supplementary groups: %v", err)
	}

	if len(groups) != 0 {
		t.Fatalf("supplementary groups remain: %v", groups)
	}

	lowerDir := os.Getenv("BYTEFENCE_ROOTFS_LOWER")
	executionsDir := os.Getenv("BYTEFENCE_ROOTFS_EXECUTIONS")
	executionID := os.Getenv("BYTEFENCE_ROOTFS_EXECUTION_ID")
	hostMarker := os.Getenv(pivotHostMarkerEnv)

	if hostMarker == "" {
		t.Fatal("host-only marker path was not provided")
	}

	manager, err := NewManager(Config{
		LowerDir:      lowerDir,
		ExecutionsDir: executionsDir,
	})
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
		t.Fatalf("Mount(): %v", err)
	}

	// Create this through the mounted OverlayFS so Mount can enforce that
	// every workspace starts empty. It is still stored in the upper layer.
	if err := os.Symlink(
		hostMarker,
		filepath.Join(execution.RootDir(), "bytefence-host-marker-link"),
	); err != nil {
		t.Fatalf("create host-marker symlink: %v", err)
	}

	if err := execution.PivotRoot(); err != nil {
		t.Fatalf("PivotRoot(): %v", err)
	}

	// Everything below this point runs relative to the new root.
	workingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd() after pivot: %v", err)
	}

	if workingDirectory != "/" {
		t.Fatalf(
			"working directory = %q, want /",
			workingDirectory,
		)
	}

	// The old root mount point must no longer exist.
	if _, err := os.Lstat("/" + oldRootMountDir); !errors.Is(
		err,
		os.ErrNotExist,
	) {
		t.Fatalf(
			"old-root mount point remains accessible: %v",
			err,
		)
	}

	// The new root must still be the OverlayFS mount.
	var filesystem syscall.Statfs_t

	if err := syscall.Statfs("/", &filesystem); err != nil {
		t.Fatalf("Statfs(/): %v", err)
	}

	if uint64(filesystem.Type) != overlayFilesystemMagic {
		t.Fatalf(
			"root filesystem type = %#x, want %#x",
			uint64(filesystem.Type),
			uint64(overlayFilesystemMagic),
		)
	}

	// Python must remain executable from the sandbox root.
	pythonPath := "/usr/bin/python3.14"

	pythonInfo, err := os.Stat(pythonPath)
	if err != nil {
		t.Fatalf("stat sandbox Python executable: %v", err)
	}

	if pythonInfo.Mode()&0111 == 0 {
		t.Fatal("sandbox Python executable has no execute permission")
	}

	// The host-only absolute path must not resolve inside the new root.
	if _, err := os.Stat(hostMarker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(
			"host-only marker is visible after pivot_root: %v",
			err,
		)
	}

	// The symlink itself should exist in the sandbox filesystem.
	linkPath := "/bytefence-host-marker-link"

	linkInfo, err := os.Lstat(linkPath)
	if err != nil {
		t.Fatalf("inspect host-marker symlink: %v", err)
	}

	if linkInfo.Mode()&os.ModeSymlink == 0 {
		t.Fatal("expected host-marker path to be a symbolic link")
	}

	linkTarget, err := os.Readlink(linkPath)
	if err != nil {
		t.Fatalf("read host-marker symlink: %v", err)
	}

	if linkTarget != hostMarker {
		t.Fatalf(
			"symlink target = %q, want %q",
			linkTarget,
			hostMarker,
		)
	}

	// Following the absolute symlink must resolve inside the new root,
	// not through the detached host root.
	if _, err := os.Stat(linkPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(
			"host-only file is accessible through symlink after pivot_root: %v",
			err,
		)
	}

	t.Log("pre-existing absolute symlink cannot escape the sandbox root")

	// Test a write to an existing lower-layer file after pivot_root.
	dpkgStatus := "/var/lib/dpkg/status"

	file, err := os.OpenFile(
		dpkgStatus,
		os.O_WRONLY|os.O_APPEND,
		0,
	)
	if err != nil {
		t.Fatalf("open dpkg status after pivot: %v", err)
	}

	_, writeErr := file.WriteString(
		"\nBYTEFENCE_PIVOT_ROOT_COPYUP=passed\n",
	)

	closeErr := file.Close()

	if writeErr != nil {
		t.Fatalf("write dpkg status: %v", writeErr)
	}

	if closeErr != nil {
		t.Fatalf("close dpkg status: %v", closeErr)
	}

	if err := os.WriteFile(
		"/bytefence-pivot-marker",
		[]byte(pivotMarkerContent),
		0644,
	); err != nil {
		t.Fatalf("create root marker: %v", err)
	}

	t.Log(
		"pivot_root succeeded; old root detached; " +
			"host-only path inaccessible; OverlayFS writes succeeded",
	)
}
