//go:build linux

package rootfs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultRuntimeMountConfig(t *testing.T) {
	cfg := DefaultRuntimeMountConfig()

	if err := cfg.validate(); err != nil {
		t.Fatalf("default runtime config is invalid: %v", err)
	}

	expectedInodes := []struct {
		name string
		got  uint64
		want uint64
	}{
		{"dev", cfg.DevInodes, defaultDevInodes},
		{"tmp", cfg.TmpInodes, defaultTmpInodes},
		{"work", cfg.WorkInodes, defaultWorkInodes},
		{"run", cfg.RunInodes, defaultRunInodes},
		{"dev/shm", cfg.DevShmInodes, defaultDevShmInodes},
	}

	for _, limit := range expectedInodes {
		if limit.got != limit.want {
			t.Errorf(
				"%s inode limit = %d, want %d",
				limit.name,
				limit.got,
				limit.want,
			)
		}
	}

	if cfg.WorkUID != 65534 {
		t.Fatalf("WorkUID = %d, want 65534", cfg.WorkUID)
	}

	if cfg.WorkGID != 65534 {
		t.Fatalf("WorkGID = %d, want 65534", cfg.WorkGID)
	}
}

func TestRuntimeMountConfigRejectsInvalidValues(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*RuntimeMountConfig)
	}{
		{name: "zero dev size", mutate: func(c *RuntimeMountConfig) { c.DevSizeBytes = 0 }},
		{name: "undersized tmp", mutate: func(c *RuntimeMountConfig) { c.TmpSizeBytes = 1024 }},
		{name: "oversized work", mutate: func(c *RuntimeMountConfig) { c.WorkSizeBytes = maxRuntimeMountSize + 1 }},
		{name: "zero run size", mutate: func(c *RuntimeMountConfig) { c.RunSizeBytes = 0 }},
		{name: "oversized dev shm", mutate: func(c *RuntimeMountConfig) { c.DevShmSizeBytes = maxRuntimeMountSize + 1 }},
		{name: "root work UID", mutate: func(c *RuntimeMountConfig) { c.WorkUID = 0 }},
		{name: "unmapped work UID", mutate: func(c *RuntimeMountConfig) { c.WorkUID = 65536 }},
		{name: "root work GID", mutate: func(c *RuntimeMountConfig) { c.WorkGID = 0 }},
		{name: "unmapped work GID", mutate: func(c *RuntimeMountConfig) { c.WorkGID = 65536 }},
		{name: "zero dev inode limit", mutate: func(c *RuntimeMountConfig) { c.DevInodes = 0 }},
		{name: "undersized tmp inode limit", mutate: func(c *RuntimeMountConfig) { c.TmpInodes = minRuntimeMountInodes - 1 }},
		{name: "oversized work inode limit", mutate: func(c *RuntimeMountConfig) { c.WorkInodes = maxRuntimeMountInodes + 1 }},
		{name: "zero run inode limit", mutate: func(c *RuntimeMountConfig) { c.RunInodes = 0 }},
		{name: "oversized dev shm inode limit", mutate: func(c *RuntimeMountConfig) { c.DevShmInodes = maxRuntimeMountInodes + 1 }},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := DefaultRuntimeMountConfig()
			test.mutate(&cfg)

			if err := cfg.validate(); err == nil {
				t.Fatal("expected invalid configuration to be rejected")
			}
		})
	}
}

func TestEnsureRelativeDirectoryCreatesNestedDirectories(t *testing.T) {
	root := t.TempDir()

	path, err := ensureRelativeDirectory(root, "dev/shm", 01777)
	if err != nil {
		t.Fatalf("ensureRelativeDirectory(): %v", err)
	}

	expected := filepath.Join(root, "dev", "shm")
	if path != expected {
		t.Fatalf("path = %q, want %q", path, expected)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() {
		t.Fatal("created mountpoint is not a directory")
	}
}

func TestEnsureRelativeDirectoryRejectsAbsolutePath(t *testing.T) {
	root := t.TempDir()

	_, err := ensureRelativeDirectory(root, "/etc", 0755)
	if err == nil {
		t.Fatal("expected absolute path to be rejected")
	}
}

func TestEnsureRelativeDirectoryRejectsTraversal(t *testing.T) {
	root := t.TempDir()

	invalidPaths := []string{"..", "../etc", "dev/../../etc", "."}
	for _, path := range invalidPaths {
		t.Run(path, func(t *testing.T) {
			if _, err := ensureRelativeDirectory(root, path, 0755); err == nil {
				t.Fatalf("expected path %q to be rejected", path)
			}
		})
	}
}

func TestEnsureRelativeDirectoryRejectsSymlinkComponent(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()

	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}

	_, err := ensureRelativeDirectory(root, "escape/child", 0755)
	if err == nil {
		t.Fatal("expected symlink component to be rejected")
	}
}

func TestMountRuntimeRequiresMountedExecution(t *testing.T) {
	manager := newTestManager(t)

	execution, err := manager.Create()
	if err != nil {
		t.Fatal(err)
	}

	defer func() {
		if err := execution.Cleanup(); err != nil {
			t.Errorf("Cleanup(): %v", err)
		}
	}()

	err = execution.MountRuntime(DefaultRuntimeMountConfig())
	if !errors.Is(err, ErrExecutionNotMounted) {
		t.Fatalf("MountRuntime() error = %v, want %v", err, ErrExecutionNotMounted)
	}
}

func TestCleanupRefusesRuntimeMountedExecution(t *testing.T) {
	manager := newTestManager(t)

	execution, err := manager.Create()
	if err != nil {
		t.Fatal(err)
	}

	execution.runtimeMounts = []string{"/test/runtime-mount"}

	err = execution.Cleanup()
	if !errors.Is(err, ErrExecutionRuntimeMounted) {
		t.Fatalf("Cleanup() error = %v, want %v", err, ErrExecutionRuntimeMounted)
	}

	execution.runtimeMounts = nil

	if err := execution.Cleanup(); err != nil {
		t.Fatalf("Cleanup() after test state reset: %v", err)
	}
}
