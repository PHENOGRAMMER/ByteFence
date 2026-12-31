//go:build linux

package rootfs

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	integrationEnabledEnv = "BYTEFENCE_ROOTFS_INTEGRATION"
	integrationHelperEnv  = "BYTEFENCE_ROOTFS_HELPER"

	defaultLowerDir      = "/var/lib/bytefence/rootfs/ubuntu-26.04-amd64-shifted"
	defaultExecutionsDir = "/var/lib/bytefence/runtime/executions"

	overlayFilesystemMagic = 0x794c7630
)

type idMapEntry struct {
	namespaceID int
	hostID      int
	size        int
}

func TestOverlayIntegration(t *testing.T) {
	if os.Getenv(integrationEnabledEnv) != "1" {
		t.Skipf(
			"set %s=1 to run the real OverlayFS integration test",
			integrationEnabledEnv,
		)
	}

	unsharePath, err := exec.LookPath("unshare")
	if err != nil {
		t.Fatalf("unshare utility not found: %v", err)
	}

	lowerDir := envOrDefault("BYTEFENCE_ROOTFS_LOWER", defaultLowerDir)
	executionsDir := envOrDefault(
		"BYTEFENCE_ROOTFS_EXECUTIONS",
		defaultExecutionsDir,
	)

	manager, err := NewManager(Config{
		LowerDir:      lowerDir,
		ExecutionsDir: executionsDir,
	})
	if err != nil {
		t.Fatalf("NewManager() error: %v", err)
	}

	relativeFile := filepath.Join("var", "lib", "dpkg", "status")
	lowerFile := filepath.Join(manager.lowerDir, relativeFile)

	originalContents, err := os.ReadFile(lowerFile)
	if err != nil {
		t.Fatalf("read original lower file: %v", err)
	}

	fileInfo, err := os.Lstat(lowerFile)
	if err != nil {
		t.Fatalf("inspect original lower file: %v", err)
	}

	if !fileInfo.Mode().IsRegular() {
		t.Fatalf("expected regular file, got %v", fileInfo.Mode())
	}

	execution, err := manager.Create()
	if err != nil {
		t.Fatalf("create execution workspace: %v", err)
	}

	defer func() {
		if err := execution.Cleanup(); err != nil {
			t.Errorf("cleanup execution workspace: %v", err)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// util-linux creates the user and mount namespaces, installs the
	// subordinate UID/GID mappings using newuidmap/newgidmap, and only
	// then executes the Go test helper.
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
		"-test.run=^TestOverlayIntegrationHelper$",
	)

	helper.Env = append(
		os.Environ(),
		integrationHelperEnv+"=1",
		"BYTEFENCE_ROOTFS_LOWER="+manager.lowerDir,
		"BYTEFENCE_ROOTFS_EXECUTIONS="+manager.executionsDir,
		"BYTEFENCE_ROOTFS_EXECUTION_ID="+execution.ID(),
	)

	output, err := helper.CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			t.Fatalf(
				"OverlayFS helper timed out: %v\n%s",
				ctx.Err(),
				output,
			)
		}

		t.Fatalf("OverlayFS helper failed: %v\n%s", err, output)
	}

	t.Logf("namespace helper output:\n%s", output)

	// Verify the lower file is completely unchanged.
	afterContents, err := os.ReadFile(lowerFile)
	if err != nil {
		t.Fatalf("read lower file after test: %v", err)
	}

	if !bytes.Equal(originalContents, afterContents) {
		t.Fatal("original lower filesystem was modified")
	}

	// Verify copy-up occurred in the upper layer.
	upperFile := filepath.Join(execution.UpperDir(), relativeFile)

	upperContents, err := os.ReadFile(upperFile)
	if err != nil {
		t.Fatalf("read copied-up upper file: %v", err)
	}

	copyUpMarker := []byte("BYTEFENCE_OVERLAY_COPYUP=passed")

	if !bytes.Contains(upperContents, copyUpMarker) {
		t.Fatal("copy-up marker not found in upper layer")
	}

	// Verify new-file creation occurred in the upper layer.
	upperMarker := filepath.Join(
		execution.UpperDir(),
		"bytefence-overlay-marker",
	)

	markerContents, err := os.ReadFile(upperMarker)
	if err != nil {
		t.Fatalf("read upper-layer marker: %v", err)
	}

	if string(markerContents) != "BYTEFENCE_OVERLAY_MARKER=passed\n" {
		t.Fatalf("unexpected marker contents: %q", markerContents)
	}

	lowerMarker := filepath.Join(
		manager.lowerDir,
		"bytefence-overlay-marker",
	)

	if _, err := os.Lstat(lowerMarker); !os.IsNotExist(err) {
		t.Fatalf("marker unexpectedly exists in lower layer: %v", err)
	}

	t.Log(
		"OverlayFS mount, subordinate ID mappings, copy-up, " +
			"upper-layer writes, and lower-layer preservation verified",
	)
}

func TestOverlayIntegrationHelper(t *testing.T) {
	if os.Getenv(integrationHelperEnv) != "1" {
		t.Skip("helper process only")
	}

	// Confirm that the process is namespace root.
	if os.Getuid() != 0 || os.Getgid() != 0 {
		t.Fatalf(
			"expected namespace UID/GID 0, got %d:%d",
			os.Getuid(),
			os.Getgid(),
		)
	}

	expectedMapping := []idMapEntry{
		{namespaceID: 0, hostID: 1000, size: 1},
		{namespaceID: 1, hostID: 100000, size: 65535},
	}

	assertIDMap(t, "/proc/self/uid_map", expectedMapping)
	assertIDMap(t, "/proc/self/gid_map", expectedMapping)

	// Multi-range mappings created through newgidmap leave setgroups
	// enabled on this system. This is expected.
	//
	// The trusted bootstrap must clear supplementary groups before
	// dropping CAP_SETGID and installing the final seccomp policy.
	setgroupsPolicy, err := os.ReadFile("/proc/self/setgroups")
	if err != nil {
		t.Fatalf("read setgroups status: %v", err)
	}

	policy := strings.TrimSpace(string(setgroupsPolicy))

	if policy != "allow" {
		t.Fatalf("expected setgroups=allow for this mapping strategy, got %q", policy)
	}

	// The bootstrap currently has CAP_SETGID inside its new user namespace.
	// Clear inherited supplementary groups before dropping capabilities.
	if err := syscall.Setgroups([]int{}); err != nil {
		t.Fatalf("clear supplementary groups: %v", err)
	}

	groups, err := syscall.Getgroups()
	if err != nil {
		t.Fatalf("read supplementary groups: %v", err)
	}

	if len(groups) != 0 {
		t.Fatalf("supplementary groups were not cleared: %v", groups)
	}

	t.Log("setgroups policy verified; supplementary groups cleared")

	lowerDir := os.Getenv("BYTEFENCE_ROOTFS_LOWER")
	executionsDir := os.Getenv("BYTEFENCE_ROOTFS_EXECUTIONS")
	executionID := os.Getenv("BYTEFENCE_ROOTFS_EXECUTION_ID")

	manager, err := NewManager(Config{
		LowerDir:      lowerDir,
		ExecutionsDir: executionsDir,
	})
	if err != nil {
		t.Fatalf("helper NewManager(): %v", err)
	}

	execution, err := manager.Open(executionID)
	if err != nil {
		t.Fatalf("helper Open(): %v", err)
	}

	// Verify that shifted host ownership resolves to original Ubuntu IDs.
	expectedOwnership := []struct {
		path  string
		owner string
	}{
		{
			path:  filepath.Join(manager.lowerDir, "var/lib/dpkg/status"),
			owner: "0:0",
		},
		{
			path:  filepath.Join(manager.lowerDir, "usr/bin/chage"),
			owner: "0:42",
		},
		{
			path:  filepath.Join(manager.lowerDir, "var/mail"),
			owner: "0:8",
		},
	}

	for _, item := range expectedOwnership {
		info, err := os.Stat(item.path)
		if err != nil {
			t.Fatalf("stat %q: %v", item.path, err)
		}

		got := strconv.Itoa(int(info.Sys().(*syscall.Stat_t).Uid)) +
			":" +
			strconv.Itoa(int(info.Sys().(*syscall.Stat_t).Gid))

		if got != item.owner {
			t.Fatalf(
				"ownership of %q = %s, want %s",
				item.path,
				got,
				item.owner,
			)
		}
	}

	// This operation must happen inside the private mount namespace.
	if err := MakeMountsPrivate(); err != nil {
		t.Fatalf("MakeMountsPrivate(): %v", err)
	}

	if err := execution.Mount(); err != nil {
		t.Fatalf("OverlayFS Mount(): %v", err)
	}

	mounted := true

	defer func() {
		if mounted {
			if err := execution.Unmount(); err != nil {
				t.Errorf("deferred OverlayFS unmount: %v", err)
			}
		}
	}()

	var filesystem syscall.Statfs_t

	if err := syscall.Statfs(execution.RootDir(), &filesystem); err != nil {
		t.Fatalf("Statfs(): %v", err)
	}

	if uint64(filesystem.Type) != overlayFilesystemMagic {
		t.Fatalf(
			"filesystem type = %#x, want OverlayFS %#x",
			uint64(filesystem.Type),
			uint64(overlayFilesystemMagic),
		)
	}

	// Modify an existing root-owned file through the merged filesystem.
	relativeFile := filepath.Join("var", "lib", "dpkg", "status")
	mergedFile := filepath.Join(execution.RootDir(), relativeFile)

	contents, err := os.ReadFile(mergedFile)
	if err != nil {
		t.Fatalf("read merged dpkg status: %v", err)
	}

	contents = append(
		contents,
		[]byte("\nBYTEFENCE_OVERLAY_COPYUP=passed\n")...,
	)

	if err := os.WriteFile(mergedFile, contents, 0644); err != nil {
		t.Fatalf("write merged dpkg status: %v", err)
	}

	// Create a new file through the merged filesystem.
	marker := filepath.Join(
		execution.RootDir(),
		"bytefence-overlay-marker",
	)

	if err := os.WriteFile(
		marker,
		[]byte("BYTEFENCE_OVERLAY_MARKER=passed\n"),
		0644,
	); err != nil {
		t.Fatalf("create merged marker: %v", err)
	}

	if err := execution.Unmount(); err != nil {
		t.Fatalf("OverlayFS Unmount(): %v", err)
	}

	mounted = false

	t.Log(
		"multi-ID namespace, original ownership, OverlayFS mount, " +
			"copy-up, and unmount succeeded",
	)
}

func assertIDMap(t *testing.T, path string, expected []idMapEntry) {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read ID mapping %q: %v", path, err)
	}

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")

	if len(lines) != len(expected) {
		t.Fatalf(
			"%s contains %d mapping lines, want %d:\n%s",
			path,
			len(lines),
			len(expected),
			data,
		)
	}

	for index, line := range lines {
		fields := strings.Fields(line)

		if len(fields) != 3 {
			t.Fatalf("invalid mapping line in %s: %q", path, line)
		}

		values := make([]int, 3)

		for i, field := range fields {
			value, err := strconv.Atoi(field)
			if err != nil {
				t.Fatalf("invalid ID mapping value %q: %v", field, err)
			}
			values[i] = value
		}

		actual := idMapEntry{
			namespaceID: values[0],
			hostID:      values[1],
			size:        values[2],
		}

		if actual != expected[index] {
			t.Fatalf(
				"%s mapping %d = %+v, want %+v",
				path,
				index,
				actual,
				expected[index],
			)
		}
	}
}

func envOrDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
