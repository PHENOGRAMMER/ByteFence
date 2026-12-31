//go:build linux

package namespaces

import (
	"errors"
	"os"
	"syscall"
)

// RequiredNamespaceFlags defines the namespaces required by ByteFence.
const RequiredNamespaceFlags = syscall.CLONE_NEWUSER |
	syscall.CLONE_NEWPID |
	syscall.CLONE_NEWNS |
	syscall.CLONE_NEWNET |
	syscall.CLONE_NEWIPC |
	syscall.CLONE_NEWUTS

// NewSysProcAttr maps namespace root to the current host user and group.
func NewSysProcAttr() *syscall.SysProcAttr {
	attr, err := NewSysProcAttrFor(os.Getuid(), os.Getgid())
	if err != nil {
		// os.Getuid and os.Getgid always return non-negative IDs.
		panic(err)
	}
	return attr
}

// NewSysProcAttrFor explicitly selects the host UID and GID
// to which container UID 0 and GID 0 will map.
func NewSysProcAttrFor(hostUID, hostGID int) (*syscall.SysProcAttr, error) {
	if hostUID < 0 || hostGID < 0 {
		return nil, errors.New("host UID and GID must be non-negative")
	}

	return &syscall.SysProcAttr{
		Cloneflags: RequiredNamespaceFlags,

		Credential: &syscall.Credential{
			Uid: 0,
			Gid: 0,
		},

		UidMappings: []syscall.SysProcIDMap{
			{
				ContainerID: 0,
				HostID:      hostUID,
				Size:        1,
			},
		},

		GidMappings: []syscall.SysProcIDMap{
			{
				ContainerID: 0,
				HostID:      hostGID,
				Size:        1,
			},
		},

		GidMappingsEnableSetgroups: false,
	}, nil
}
