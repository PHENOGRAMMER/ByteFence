//go:build linux && amd64

package launcher

import (
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/phenogrammer/bytefence/supervisor/internal/cgroups"
)

const maxInheritedFiles = 4

// StartInCgroup builds the trusted namespace command and starts it atomically
// inside the supplied cgroup.
//
// It deliberately uses Cgroup.Start instead of exec.Cmd.Start.
// This ensures the process enters the target cgroup during creation.
//
// The caller owns the returned command and must call cmd.Wait exactly once.
func StartInCgroup(
	group *cgroups.Cgroup,
	cfg NamespaceConfig,
) (*exec.Cmd, error) {
	return StartInCgroupWithFiles(group, cfg)
}

// StartInCgroupWithFiles starts the namespace command with explicitly
// inherited file descriptors.
//
// ExtraFiles[0] becomes FD 3 in the executed process, ExtraFiles[1]
// becomes FD 4, and so on.
//
// The caller retains ownership of the supplied files and should close
// its copies after StartInCgroupWithFiles returns successfully.
func StartInCgroupWithFiles(
	group *cgroups.Cgroup,
	cfg NamespaceConfig,
	extraFiles ...*os.File,
) (*exec.Cmd, error) {
	if group == nil {
		return nil, errors.New("target cgroup cannot be nil")
	}

	cmd, err := NewNamespaceCommandWithFiles(cfg, extraFiles...)
	if err != nil {
		return nil, fmt.Errorf("build namespace command: %w", err)
	}

	if err := group.Start(cmd); err != nil {
		return nil, fmt.Errorf("start namespace command inside cgroup: %w", err)
	}

	if cmd.Process == nil {
		return nil, errors.New("cgroup start succeeded without a process handle")
	}

	return cmd, nil
}

// NewNamespaceCommandWithFiles builds a namespace command with a bounded
// number of explicitly inherited descriptors.
//
// This function does not start the process.
func NewNamespaceCommandWithFiles(
	cfg NamespaceConfig,
	extraFiles ...*os.File,
) (*exec.Cmd, error) {
	if len(extraFiles) > maxInheritedFiles {
		return nil, fmt.Errorf(
			"too many inherited descriptors: maximum is %d",
			maxInheritedFiles,
		)
	}

	if cfg.ExecuteSource && len(extraFiles) != 1 {
		return nil, errors.New(
			"source execution requires exactly one inherited source descriptor",
		)
	}

	for index, file := range extraFiles {
		if file == nil {
			return nil, fmt.Errorf(
				"inherited descriptor %d is nil",
				index,
			)
		}

		if _, err := file.Stat(); err != nil {
			return nil, fmt.Errorf(
				"inherited descriptor %d is unavailable: %w",
				index,
				err,
			)
		}
	}

	cmd, err := NewNamespaceCommand(cfg)
	if err != nil {
		return nil, err
	}

	cmd.ExtraFiles = append([]*os.File(nil), extraFiles...)

	return cmd, nil
}
