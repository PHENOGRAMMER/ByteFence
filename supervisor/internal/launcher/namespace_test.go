//go:build linux && amd64

package launcher

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func makeTestExecutable(t *testing.T, path string) {
	t.Helper()

	if err := os.WriteFile(
		path,
		[]byte("#!/bin/sh\nexit 0\n"),
		0755,
	); err != nil {
		t.Fatalf("create test executable: %v", err)
	}
}

func makeValidNamespaceConfig(t *testing.T) NamespaceConfig {
	t.Helper()

	base := t.TempDir()

	lowerRootFS := filepath.Join(base, "rootfs")
	executionsDir := filepath.Join(base, "executions")

	if err := os.Mkdir(lowerRootFS, 0755); err != nil {
		t.Fatal(err)
	}

	if err := os.Mkdir(executionsDir, 0755); err != nil {
		t.Fatal(err)
	}

	unsharePath := filepath.Join(base, "unshare")
	supervisorPath := filepath.Join(base, "bytefence-supervisor")

	makeTestExecutable(t, unsharePath)
	makeTestExecutable(t, supervisorPath)

	return NamespaceConfig{
		UnsharePath:    unsharePath,
		SupervisorPath: supervisorPath,
		LowerRootFS:    lowerRootFS,
		ExecutionsDir:  executionsDir,
		ExecutionID:    strings.Repeat("a", 32),
	}
}

func TestNewNamespaceCommandBuildsExpectedArguments(t *testing.T) {
	cfg := makeValidNamespaceConfig(t)

	cmd, err := NewNamespaceCommand(cfg)
	if err != nil {
		t.Fatalf("NewNamespaceCommand(): %v", err)
	}

	want := []string{
		cfg.UnsharePath,

		"--user",
		"--map-auto",
		"--map-root-user",

		"--mount",
		"--pid",
		"--fork",
		"--net",
		"--ipc",
		"--uts",

		"--propagation",
		"private",

		"--",
		cfg.SupervisorPath,

		"--internal-init",
		"--rootfs-lower",
		cfg.LowerRootFS,
		"--executions-dir",
		cfg.ExecutionsDir,
		"--execution-id",
		cfg.ExecutionID,
	}

	if !reflect.DeepEqual(cmd.Args, want) {
		t.Fatalf(
			"unexpected command arguments:\n got: %#v\nwant: %#v",
			cmd.Args,
			want,
		)
	}

	if cmd.Dir != "/" {
		t.Errorf("working directory = %q, want /", cmd.Dir)
	}

	if cmd.SysProcAttr != nil {
		t.Error("namespace command must not override cgroup process attributes")
	}
}

func TestNewNamespaceCommandAddsExecuteSourceFlag(t *testing.T) {
	cfg := makeValidNamespaceConfig(t)
	cfg.ExecuteSource = true

	cmd, err := NewNamespaceCommand(cfg)
	if err != nil {
		t.Fatalf("NewNamespaceCommand(): %v", err)
	}

	if cmd.Args[len(cmd.Args)-1] != "--execute-source" {
		t.Fatalf(
			"last argument = %q, want --execute-source",
			cmd.Args[len(cmd.Args)-1],
		)
	}
}

func TestNewNamespaceCommandUsesMinimalEnvironment(t *testing.T) {
	cfg := makeValidNamespaceConfig(t)

	cmd, err := NewNamespaceCommand(cfg)
	if err != nil {
		t.Fatalf("NewNamespaceCommand(): %v", err)
	}

	want := []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C",
		"LC_ALL=C",
		"GOMAXPROCS=1",
	}

	if !reflect.DeepEqual(cmd.Env, want) {
		t.Fatalf(
			"unexpected environment:\n got: %#v\nwant: %#v",
			cmd.Env,
			want,
		)
	}

	for _, value := range cmd.Env {
		if strings.Contains(value, "PYTHON_CODE") {
			t.Fatal("environment unexpectedly contains user source")
		}
	}
}

func TestNewNamespaceCommandWithFiles(t *testing.T) {
	cfg := makeValidNamespaceConfig(t)

	first, err := os.CreateTemp(t.TempDir(), "source-")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()

	second, err := os.CreateTemp(t.TempDir(), "metadata-")
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	cmd, err := NewNamespaceCommandWithFiles(cfg, first, second)
	if err != nil {
		t.Fatalf("NewNamespaceCommandWithFiles(): %v", err)
	}

	if len(cmd.ExtraFiles) != 2 {
		t.Fatalf("ExtraFiles length = %d, want 2", len(cmd.ExtraFiles))
	}

	if cmd.ExtraFiles[0] != first {
		t.Fatal("first inherited file was not preserved")
	}

	if cmd.ExtraFiles[1] != second {
		t.Fatal("second inherited file was not preserved")
	}

	if cmd.Args[0] != cfg.UnsharePath {
		t.Fatalf("unexpected executable: %s", cmd.Args[0])
	}
}

func TestNewNamespaceCommandWithFilesRequiresSourceDescriptor(t *testing.T) {
	cfg := makeValidNamespaceConfig(t)
	cfg.ExecuteSource = true

	_, err := NewNamespaceCommandWithFiles(cfg)
	if err == nil || err.Error() != "source execution requires exactly one inherited source descriptor" {
		t.Fatalf("error = %v, want exactly-one-source-descriptor error", err)
	}

	source, err := os.CreateTemp(t.TempDir(), "source-")
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()

	cmd, err := NewNamespaceCommandWithFiles(cfg, source)
	if err != nil {
		t.Fatalf("NewNamespaceCommandWithFiles() with source descriptor: %v", err)
	}

	if len(cmd.ExtraFiles) != 1 || cmd.ExtraFiles[0] != source {
		t.Fatalf("ExtraFiles = %#v, want only the source descriptor", cmd.ExtraFiles)
	}
}

func TestNewNamespaceCommandWithFilesRejectsNil(t *testing.T) {
	cfg := makeValidNamespaceConfig(t)

	_, err := NewNamespaceCommandWithFiles(cfg, nil)
	if err == nil {
		t.Fatal("expected nil inherited descriptor to be rejected")
	}
}

func TestNewNamespaceCommandWithFilesRejectsClosedFile(t *testing.T) {
	cfg := makeValidNamespaceConfig(t)

	file, err := os.CreateTemp(t.TempDir(), "closed-")
	if err != nil {
		t.Fatal(err)
	}

	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	_, err = NewNamespaceCommandWithFiles(cfg, file)
	if err == nil {
		t.Fatal("expected closed inherited descriptor to be rejected")
	}
}

func TestNewNamespaceCommandWithFilesLimitsDescriptorCount(t *testing.T) {
	cfg := makeValidNamespaceConfig(t)

	files := make([]*os.File, maxInheritedFiles+1)

	for index := range files {
		file, err := os.CreateTemp(t.TempDir(), "extra-")
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()

		files[index] = file
	}

	_, err := NewNamespaceCommandWithFiles(cfg, files...)
	if err == nil {
		t.Fatal("expected excessive inherited descriptors to be rejected")
	}
}

func TestNewNamespaceCommandRejectsInvalidConfiguration(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*testing.T, *NamespaceConfig)
	}{
		{
			name: "relative unshare path",
			mutate: func(_ *testing.T, cfg *NamespaceConfig) {
				cfg.UnsharePath = "unshare"
			},
		},
		{
			name: "missing supervisor executable",
			mutate: func(_ *testing.T, cfg *NamespaceConfig) {
				cfg.SupervisorPath = "/does/not/exist"
			},
		},
		{
			name: "relative lower rootfs",
			mutate: func(_ *testing.T, cfg *NamespaceConfig) {
				cfg.LowerRootFS = "rootfs"
			},
		},
		{
			name: "empty execution directory",
			mutate: func(_ *testing.T, cfg *NamespaceConfig) {
				cfg.ExecutionsDir = ""
			},
		},
		{
			name: "invalid execution ID",
			mutate: func(_ *testing.T, cfg *NamespaceConfig) {
				cfg.ExecutionID = "../invalid"
			},
		},
		{
			name: "short execution ID",
			mutate: func(_ *testing.T, cfg *NamespaceConfig) {
				cfg.ExecutionID = "abcd"
			},
		},
		{
			name: "uppercase execution ID",
			mutate: func(_ *testing.T, cfg *NamespaceConfig) {
				cfg.ExecutionID = strings.Repeat("A", 32)
			},
		},
		{
			name: "overlapping rootfs and executions directory",
			mutate: func(t *testing.T, cfg *NamespaceConfig) {
				nested := filepath.Join(cfg.LowerRootFS, "executions")

				if err := os.Mkdir(nested, 0755); err != nil {
					t.Fatal(err)
				}

				cfg.ExecutionsDir = nested
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := makeValidNamespaceConfig(t)
			test.mutate(t, &cfg)

			if _, err := NewNamespaceCommand(cfg); err == nil {
				t.Fatal("expected configuration validation to fail")
			}
		})
	}
}

func TestValidExecutionID(t *testing.T) {
	tests := []struct {
		id    string
		valid bool
	}{
		{strings.Repeat("a", 32), true},
		{strings.Repeat("0", 32), true},
		{strings.Repeat("f", 32), true},
		{strings.Repeat("A", 32), false},
		{strings.Repeat("g", 32), false},
		{strings.Repeat("a", 31), false},
		{strings.Repeat("a", 33), false},
		{"", false},
	}

	for _, test := range tests {
		if got := validExecutionID(test.id); got != test.valid {
			t.Errorf(
				"validExecutionID(%q) = %v, want %v",
				test.id,
				got,
				test.valid,
			)
		}
	}
}
