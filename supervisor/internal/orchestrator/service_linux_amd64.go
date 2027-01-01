//go:build linux && amd64

package orchestrator

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/phenogrammer/bytefence/supervisor/internal/cgroups"
	"github.com/phenogrammer/bytefence/supervisor/internal/rootfs"
)

const defaultUnsharePath = "/usr/bin/unshare"

// Config contains trusted host-side configuration for the
// ByteFence execution service.
type Config struct {
	// CgroupRoot is the delegated cgroup v2 parent.
	CgroupRoot string

	// LowerRootFS is the immutable base Ubuntu filesystem.
	LowerRootFS string

	// ExecutionsDir stores per-execution writable workspaces.
	ExecutionsDir string

	// SupervisorPath identifies the trusted supervisor executable.
	SupervisorPath string

	// UnsharePath identifies the trusted util-linux unshare executable.
	UnsharePath string
}

// Service owns the managers required to orchestrate sandbox executions.
type Service struct {
	config Config

	cgroupManager *cgroups.Manager
	rootfsManager *rootfs.Manager
}

// New initializes the execution orchestration service.
//
// It validates trusted runtime paths and verifies that the delegated
// cgroup hierarchy is ready before accepting execution requests.
func New(cfg Config) (*Service, error) {
	cfg, err := normalizeConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("validate orchestrator configuration: %w", err)
	}

	cgroupManager, err := cgroups.NewManager(cfg.CgroupRoot)
	if err != nil {
		return nil, fmt.Errorf("initialize cgroup manager: %w", err)
	}

	rootfsManager, err := rootfs.NewManager(rootfs.Config{
		LowerDir:      cfg.LowerRootFS,
		ExecutionsDir: cfg.ExecutionsDir,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize rootfs manager: %w", err)
	}

	return &Service{
		config:        cfg,
		cgroupManager: cgroupManager,
		rootfsManager: rootfsManager,
	}, nil
}

// normalizeConfig validates and resolves all trusted runtime paths.
func normalizeConfig(cfg Config) (Config, error) {
	var err error

	cfg.CgroupRoot, err = resolveDirectory(
		cfg.CgroupRoot,
		"cgroup root",
	)
	if err != nil {
		return Config{}, err
	}

	cfg.LowerRootFS, err = resolveDirectory(
		cfg.LowerRootFS,
		"lower root filesystem",
	)
	if err != nil {
		return Config{}, err
	}

	cfg.ExecutionsDir, err = resolveDirectory(
		cfg.ExecutionsDir,
		"executions directory",
	)
	if err != nil {
		return Config{}, err
	}

	if cfg.SupervisorPath == "" {
		cfg.SupervisorPath, err = os.Executable()
		if err != nil {
			return Config{}, fmt.Errorf(
				"resolve running supervisor executable: %w",
				err,
			)
		}
	}

	cfg.SupervisorPath, err = resolveExecutable(
		cfg.SupervisorPath,
		"supervisor",
	)
	if err != nil {
		return Config{}, err
	}

	if cfg.UnsharePath == "" {
		cfg.UnsharePath = defaultUnsharePath
	}

	cfg.UnsharePath, err = resolveExecutable(
		cfg.UnsharePath,
		"unshare",
	)
	if err != nil {
		return Config{}, err
	}

	return cfg, nil
}

// resolveDirectory validates an existing absolute directory.
//
// Symlinked directory paths are rejected because workspace and cgroup
// paths must remain stable throughout an execution.
func resolveDirectory(path, description string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%s path cannot be empty", description)
	}

	if !filepath.IsAbs(path) {
		return "", fmt.Errorf(
			"%s path must be absolute: %q",
			description,
			path,
		)
	}

	if filepath.Clean(path) != path {
		return "", fmt.Errorf(
			"%s path must be clean: %q",
			description,
			path,
		)
	}

	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf(
			"resolve %s path: %w",
			description,
			err,
		)
	}

	if resolved != path {
		return "", fmt.Errorf(
			"%s path must not contain symlink components",
			description,
		)
	}

	info, err := os.Lstat(resolved)
	if err != nil {
		return "", fmt.Errorf(
			"inspect %s: %w",
			description,
			err,
		)
	}

	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", fmt.Errorf(
			"%s must be a real directory",
			description,
		)
	}

	return resolved, nil
}

// resolveExecutable validates an existing trusted executable.
func resolveExecutable(path, description string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%s executable path cannot be empty", description)
	}

	if !filepath.IsAbs(path) {
		return "", fmt.Errorf(
			"%s executable path must be absolute: %q",
			description,
			path,
		)
	}

	if filepath.Clean(path) != path {
		return "", fmt.Errorf(
			"%s executable path must be clean: %q",
			description,
			path,
		)
	}

	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf(
			"resolve %s executable: %w",
			description,
			err,
		)
	}

	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf(
			"inspect %s executable: %w",
			description,
			err,
		)
	}

	if !info.Mode().IsRegular() {
		return "", errors.New(
			description + " executable must be a regular file",
		)
	}

	if info.Mode().Perm()&0111 == 0 {
		return "", errors.New(
			description + " executable does not have execute permission",
		)
	}

	return resolved, nil
}
