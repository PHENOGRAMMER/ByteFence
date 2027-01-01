//go:build linux && amd64

package orchestrator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/phenogrammer/bytefence/supervisor/internal/protocol"
)

func createTestExecutable(t *testing.T, path string) {
	t.Helper()

	if err := os.WriteFile(
		path,
		[]byte("#!/bin/sh\nexit 0\n"),
		0755,
	); err != nil {
		t.Fatalf("create test executable: %v", err)
	}
}

func createTestConfig(t *testing.T) Config {
	t.Helper()

	base := t.TempDir()

	cgroupRoot := filepath.Join(base, "cgroup")
	lowerRootFS := filepath.Join(base, "rootfs")
	executionsDir := filepath.Join(base, "executions")

	for _, path := range []string{
		cgroupRoot,
		lowerRootFS,
		executionsDir,
	} {
		if err := os.MkdirAll(path, 0755); err != nil {
			t.Fatalf("create test directory: %v", err)
		}
	}

	cgroupFiles := map[string]string{
		"cgroup.controllers":     "cpu memory pids",
		"cgroup.subtree_control": "cpu memory pids",
		"cgroup.type":            "domain",
		"cgroup.procs":           "",
	}

	for name, content := range cgroupFiles {
		path := filepath.Join(cgroupRoot, name)

		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatalf("create cgroup fixture %s: %v", name, err)
		}
	}

	supervisorPath := filepath.Join(base, "bytefence-supervisor")
	unsharePath := filepath.Join(base, "unshare")

	createTestExecutable(t, supervisorPath)
	createTestExecutable(t, unsharePath)

	return Config{
		CgroupRoot:     cgroupRoot,
		LowerRootFS:    lowerRootFS,
		ExecutionsDir:  executionsDir,
		SupervisorPath: supervisorPath,
		UnsharePath:    unsharePath,
	}
}

func TestNewInitializesManagers(t *testing.T) {
	cfg := createTestConfig(t)

	service, err := New(cfg)
	if err != nil {
		t.Fatalf("initialize orchestrator: %v", err)
	}

	if service == nil {
		t.Fatal("expected an initialized service")
	}

	if service.cgroupManager == nil {
		t.Fatal("cgroup manager was not initialized")
	}

	if service.rootfsManager == nil {
		t.Fatal("rootfs manager was not initialized")
	}

	if service.config.SupervisorPath != cfg.SupervisorPath {
		t.Fatal("supervisor executable path changed unexpectedly")
	}
}

func TestNewRejectsMissingConfiguration(t *testing.T) {
	_, err := New(Config{})

	if err == nil {
		t.Fatal("expected missing configuration to be rejected")
	}
}

func TestNewRejectsRelativeCgroupPath(t *testing.T) {
	cfg := createTestConfig(t)
	cfg.CgroupRoot = "relative/cgroup"

	_, err := New(cfg)

	if err == nil {
		t.Fatal("expected relative cgroup path to be rejected")
	}

	if !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestNewRejectsInvalidCgroupHierarchy(t *testing.T) {
	cfg := createTestConfig(t)

	invalidRoot := filepath.Join(t.TempDir(), "invalid-cgroup")

	if err := os.Mkdir(invalidRoot, 0755); err != nil {
		t.Fatal(err)
	}

	cfg.CgroupRoot = invalidRoot

	_, err := New(cfg)

	if err == nil {
		t.Fatal("expected invalid cgroup hierarchy to be rejected")
	}
}

func TestNewRejectsOverlappingRootfsDirectories(t *testing.T) {
	cfg := createTestConfig(t)

	cfg.ExecutionsDir = filepath.Join(
		cfg.LowerRootFS,
		"executions",
	)

	if err := os.Mkdir(cfg.ExecutionsDir, 0755); err != nil {
		t.Fatal(err)
	}

	_, err := New(cfg)

	if err == nil {
		t.Fatal("expected overlapping rootfs directories to be rejected")
	}
}

func TestNewRejectsNonExecutableSupervisor(t *testing.T) {
	cfg := createTestConfig(t)

	if err := os.Chmod(cfg.SupervisorPath, 0644); err != nil {
		t.Fatal(err)
	}

	_, err := New(cfg)

	if err == nil {
		t.Fatal("expected non-executable supervisor binary to be rejected")
	}
}

func TestValidatePayload(t *testing.T) {
	valid := protocol.ExecutePayload{
		Language:       "python",
		Code:           "print('ByteFence')",
		TimeoutSeconds: 5,
		MemoryLimitMB:  256,
	}

	if err := validatePayload(valid); err != nil {
		t.Fatalf("valid payload rejected: %v", err)
	}
}

func TestValidatePayloadRejectsInvalidRequests(t *testing.T) {
	valid := protocol.ExecutePayload{
		Language:       "python",
		Code:           "print('ByteFence')",
		TimeoutSeconds: 5,
		MemoryLimitMB:  256,
	}

	tests := []struct {
		name   string
		modify func(*protocol.ExecutePayload)
	}{
		{
			name: "unsupported language",
			modify: func(p *protocol.ExecutePayload) {
				p.Language = "javascript"
			},
		},
		{
			name: "empty source",
			modify: func(p *protocol.ExecutePayload) {
				p.Code = "   "
			},
		},
		{
			name: "timeout below minimum",
			modify: func(p *protocol.ExecutePayload) {
				p.TimeoutSeconds = 0
			},
		},
		{
			name: "timeout above maximum",
			modify: func(p *protocol.ExecutePayload) {
				p.TimeoutSeconds = 31
			},
		},
		{
			name: "memory below minimum",
			modify: func(p *protocol.ExecutePayload) {
				p.MemoryLimitMB = 31
			},
		},
		{
			name: "memory above maximum",
			modify: func(p *protocol.ExecutePayload) {
				p.MemoryLimitMB = 1025
			},
		},
		{
			name: "source too long",
			modify: func(p *protocol.ExecutePayload) {
				p.Code = strings.Repeat("a", 100001)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload := valid
			tt.modify(&payload)

			if err := validatePayload(payload); err == nil {
				t.Fatal("expected invalid payload to be rejected")
			}
		})
	}
}

func TestLimitsForPayload(t *testing.T) {
	payload := protocol.ExecutePayload{
		Language:       "python",
		Code:           "print('ByteFence')",
		TimeoutSeconds: 5,
		MemoryLimitMB:  256,
	}

	limits := limitsFor(payload)

	if limits.MemoryBytes != 256*1024*1024 {
		t.Fatalf("unexpected memory limit: %d", limits.MemoryBytes)
	}

	if limits.CPUQuotaMicros != 100000 {
		t.Fatalf("unexpected CPU quota: %d", limits.CPUQuotaMicros)
	}

	if limits.CPUPeriodMicros != 100000 {
		t.Fatalf("unexpected CPU period: %d", limits.CPUPeriodMicros)
	}

	if limits.MemorySwapBytes != 0 {
		t.Fatalf("swap must be disabled, got %d", limits.MemorySwapBytes)
	}

	if limits.PidsMax != 32 {
		t.Fatalf("unexpected PID limit: %d", limits.PidsMax)
	}
}
