//go:build linux && amd64

package launcher

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const defaultUnsharePath = "/usr/bin/unshare"

// NamespaceConfig contains trusted configuration for a sandbox namespace.
//
// Execution source code is deliberately not accepted here. It will be
// transported separately through a controlled file descriptor.
type NamespaceConfig struct {
	UnsharePath    string
	SupervisorPath string
	LowerRootFS    string
	ExecutionsDir  string
	ExecutionID    string
	ExecuteSource  bool
}

// NewNamespaceCommand constructs the trusted namespace-init command.
//
// The command starts the ByteFence supervisor binary in internal-init mode
// inside the namespaces created by util-linux unshare.
//
// The caller must start the returned command through Cgroup.Start().
// Starting it directly with cmd.Start() does not provide cgroup containment.
func NewNamespaceCommand(cfg NamespaceConfig) (*exec.Cmd, error) {
	unsharePath := cfg.UnsharePath
	if unsharePath == "" {
		unsharePath = defaultUnsharePath
	}

	var err error

	unsharePath, err = resolveExecutable(unsharePath)
	if err != nil {
		return nil, fmt.Errorf("validate unshare executable: %w", err)
	}

	supervisorPath, err := resolveExecutable(cfg.SupervisorPath)
	if err != nil {
		return nil, fmt.Errorf("validate supervisor executable: %w", err)
	}

	lowerRootFS, err := resolveDirectory(cfg.LowerRootFS)
	if err != nil {
		return nil, fmt.Errorf("validate lower root filesystem: %w", err)
	}

	executionsDir, err := resolveDirectory(cfg.ExecutionsDir)
	if err != nil {
		return nil, fmt.Errorf("validate executions directory: %w", err)
	}

	if pathsOverlap(lowerRootFS, executionsDir) {
		return nil, errors.New(
			"lower root filesystem and executions directory must not overlap",
		)
	}

	if !validExecutionID(cfg.ExecutionID) {
		return nil, errors.New("execution ID must be 32 lowercase hexadecimal characters")
	}

	args := []string{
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
		supervisorPath,

		"--internal-init",
		"--rootfs-lower",
		lowerRootFS,
		"--executions-dir",
		executionsDir,
		"--execution-id",
		cfg.ExecutionID,
	}

	if cfg.ExecuteSource {
		args = append(args, "--execute-source")
	}

	cmd := exec.Command(unsharePath, args...)

	// Do not inherit arbitrary supervisor environment variables.
	cmd.Env = []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C",
		"LC_ALL=C",
		"GOMAXPROCS=1",
	}

	cmd.Dir = string(filepath.Separator)

	return cmd, nil
}

func resolveExecutable(path string) (string, error) {
	if path == "" {
		return "", errors.New("executable path cannot be empty")
	}

	if !filepath.IsAbs(path) {
		return "", errors.New("executable path must be absolute")
	}

	if filepath.Clean(path) != path {
		return "", errors.New("executable path must be clean")
	}

	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve executable path: %w", err)
	}

	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("inspect executable: %w", err)
	}

	if !info.Mode().IsRegular() {
		return "", errors.New("executable must be a regular file")
	}

	if info.Mode().Perm()&0111 == 0 {
		return "", errors.New("file is not executable")
	}

	return resolved, nil
}

func resolveDirectory(path string) (string, error) {
	if path == "" {
		return "", errors.New("directory path cannot be empty")
	}

	if !filepath.IsAbs(path) {
		return "", errors.New("directory path must be absolute")
	}

	if filepath.Clean(path) != path {
		return "", errors.New("directory path must be clean")
	}

	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve directory path: %w", err)
	}

	// Reject symlinked directory paths. The configured workspace paths
	// should be stable, supervisor-controlled filesystem locations.
	if resolved != path {
		return "", errors.New("directory path must not contain symlink components")
	}

	info, err := os.Lstat(resolved)
	if err != nil {
		return "", fmt.Errorf("inspect directory: %w", err)
	}

	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", errors.New("path must be a real directory")
	}

	return resolved, nil
}

func validExecutionID(id string) bool {
	if len(id) != 32 {
		return false
	}

	for _, char := range id {
		if !(char >= '0' && char <= '9') &&
			!(char >= 'a' && char <= 'f') {
			return false
		}
	}

	return true
}

func pathsOverlap(first, second string) bool {
	return isWithin(first, second) || isWithin(second, first)
}

func isWithin(parent, candidate string) bool {
	relative, err := filepath.Rel(parent, candidate)
	if err != nil {
		return false
	}

	return relative == "." ||
		(relative != ".." &&
			!strings.HasPrefix(
				relative,
				".."+string(os.PathSeparator),
			))
}
