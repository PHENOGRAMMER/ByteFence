//go:build linux

package namespaces

import (
	"os"
	"syscall"
	"testing"
)

func TestRequiredNamespaceFlags(t *testing.T) {
	attr := NewSysProcAttr()

	if attr.Cloneflags != RequiredNamespaceFlags {
		t.Fatalf(
			"Expected namespace flags %v, got %v",
			RequiredNamespaceFlags,
			attr.Cloneflags,
		)
	}

	required := []struct {
		name string
		flag uintptr
	}{
		{"user", syscall.CLONE_NEWUSER},
		{"PID", syscall.CLONE_NEWPID},
		{"mount", syscall.CLONE_NEWNS},
		{"network", syscall.CLONE_NEWNET},
		{"IPC", syscall.CLONE_NEWIPC},
		{"UTS", syscall.CLONE_NEWUTS},
	}

	for _, namespace := range required {
		if attr.Cloneflags&namespace.flag == 0 {
			t.Errorf(
				"Required %s namespace flag is missing",
				namespace.name,
			)
		}
	}
}

func TestUIDMapping(t *testing.T) {
	attr := NewSysProcAttr()

	if len(attr.UidMappings) != 1 {
		t.Fatalf(
			"Expected one UID mapping, got %d",
			len(attr.UidMappings),
		)
	}

	mapping := attr.UidMappings[0]

	if mapping.ContainerID != 0 {
		t.Errorf("Expected container UID 0, got %d", mapping.ContainerID)
	}

	if mapping.HostID != os.Getuid() {
		t.Errorf(
			"Expected host UID %d, got %d",
			os.Getuid(),
			mapping.HostID,
		)
	}

	if mapping.Size != 1 {
		t.Errorf("Expected mapping size 1, got %d", mapping.Size)
	}
}

func TestGIDMapping(t *testing.T) {
	attr := NewSysProcAttr()

	if len(attr.GidMappings) != 1 {
		t.Fatalf(
			"Expected one GID mapping, got %d",
			len(attr.GidMappings),
		)
	}

	mapping := attr.GidMappings[0]

	if mapping.ContainerID != 0 {
		t.Errorf("Expected container GID 0, got %d", mapping.ContainerID)
	}

	if mapping.HostID != os.Getgid() {
		t.Errorf(
			"Expected host GID %d, got %d",
			os.Getgid(),
			mapping.HostID,
		)
	}

	if mapping.Size != 1 {
		t.Errorf("Expected mapping size 1, got %d", mapping.Size)
	}
}

func TestSetgroupsDisabled(t *testing.T) {
	attr := NewSysProcAttr()

	if attr.GidMappingsEnableSetgroups {
		t.Fatal("Expected setgroups to be disabled")
	}
}

func TestNoUnexpectedUnshareFlags(t *testing.T) {
	attr := NewSysProcAttr()

	if attr.Unshareflags != 0 {
		t.Errorf(
			"Expected no additional unshare flags, got %v",
			attr.Unshareflags,
		)
	}
}

func TestExplicitIDMapping(t *testing.T) {
	attr, err := NewSysProcAttrFor(1000, 1000)
	if err != nil {
		t.Fatal(err)
	}

	if attr.UidMappings[0].HostID != 1000 {
		t.Fatal("Incorrect host UID mapping")
	}

	if attr.GidMappings[0].HostID != 1000 {
		t.Fatal("Incorrect host GID mapping")
	}

	if attr.Credential == nil ||
		attr.Credential.Uid != 0 ||
		attr.Credential.Gid != 0 {
		t.Fatal("Expected process credentials to use namespace root")
	}
}

func TestExplicitIDMappingRejectsNegativeIDs(t *testing.T) {
	if _, err := NewSysProcAttrFor(-1, 1000); err == nil {
		t.Fatal("Expected negative UID to be rejected")
	}

	if _, err := NewSysProcAttrFor(1000, -1); err == nil {
		t.Fatal("Expected negative GID to be rejected")
	}
}
