//go:build linux

package mounts

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

// MakeRootPrivate recursively changes mount propagation beneath /.
//
// SECURITY REQUIREMENT:
// Call this only after the process has entered its dedicated mount
// namespace. Calling it in the host mount namespace would modify
// the host's mount propagation configuration.
func MakeRootPrivate() error {
	flags := uintptr(syscall.MS_REC | syscall.MS_PRIVATE)

	if err := syscall.Mount("", "/", "", flags, ""); err != nil {
		return fmt.Errorf(
			"make root mount tree recursively private: %w",
			err,
		)
	}

	return nil
}

// VerifyRootPrivate checks mount propagation in the current process.
func VerifyRootPrivate() error {
	file, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return fmt.Errorf("open mountinfo: %w", err)
	}
	defer file.Close()

	return VerifyPrivateMountInfo(file)
}

// VerifyPrivateMountInfo verifies that the mount entries have no
// shared, slave/master, propagate_from, or unbindable propagation tags.
//
// Linux mountinfo represents private mounts without these optional tags.
func VerifyPrivateMountInfo(reader io.Reader) error {
	scanner := bufio.NewScanner(reader)

	// Mountinfo lines can be long, so increase Scanner's default limit.
	scanner.Buffer(make([]byte, 4096), 1<<20)

	lineNumber := 0
	mountCount := 0

	for scanner.Scan() {
		lineNumber++

		line := scanner.Text()

		if strings.TrimSpace(line) == "" {
			continue
		}

		separator := strings.Index(line, " - ")
		if separator < 0 {
			return fmt.Errorf(
				"mountinfo line %d has no separator",
				lineNumber,
			)
		}

		fields := strings.Fields(line[:separator])

		// Required fields:
		// mount ID, parent ID, major:minor, root,
		// mount point, mount options.
		if len(fields) < 6 {
			return fmt.Errorf(
				"mountinfo line %d has incomplete fields",
				lineNumber,
			)
		}

		mountID := fields[0]

		// Optional propagation fields start after mount options.
		for _, optional := range fields[6:] {
			switch {
			case strings.HasPrefix(optional, "shared:"):
				return fmt.Errorf(
					"mount %s is shared (%s)",
					mountID,
					optional,
				)

			case strings.HasPrefix(optional, "master:"):
				return fmt.Errorf(
					"mount %s is a slave (%s)",
					mountID,
					optional,
				)

			case strings.HasPrefix(optional, "propagate_from:"):
				return fmt.Errorf(
					"mount %s has propagation source (%s)",
					mountID,
					optional,
				)

			case optional == "unbindable":
				return fmt.Errorf(
					"mount %s is unbindable rather than private",
					mountID,
				)
			}
		}

		mountCount++
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read mountinfo: %w", err)
	}

	if mountCount == 0 {
		return errors.New("mountinfo contains no mount entries")
	}

	return nil
}

// MakeRootReadOnly remounts only the current root mount as read-only.
//
// This uses a bind remount so the read-only flag applies to this mount,
// not to the underlying filesystem superblock. It is deliberately
// non-recursive: separately mounted filesystems such as /work and /tmp
// retain their own mount flags.
//
// Call only after entering the execution's dedicated mount namespace,
// pivoting into its root, and completing all required root filesystem setup.
func MakeRootReadOnly() error {
	flags := uintptr(
		syscall.MS_BIND |
			syscall.MS_REMOUNT |
			syscall.MS_RDONLY |
			syscall.MS_NOSUID |
			syscall.MS_NODEV,
	)

	if err := syscall.Mount("", "/", "", flags, ""); err != nil {
		return fmt.Errorf("remount execution root read-only: %w", err)
	}

	if err := VerifyRootReadOnly(); err != nil {
		return fmt.Errorf("verify read-only execution root: %w", err)
	}

	return nil
}

// VerifyRootReadOnly checks that the current root mount is read-only
// and retains its nosuid and nodev restrictions.
func VerifyRootReadOnly() error {
	file, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return fmt.Errorf("open mountinfo: %w", err)
	}
	defer file.Close()

	return VerifyRootReadOnlyMountInfo(file)
}

// VerifyRootReadOnlyMountInfo verifies the per-mount options of the
// filesystem mounted at /. It intentionally reads the mount options
// before the " - " separator, not the filesystem superblock options.
func VerifyRootReadOnlyMountInfo(reader io.Reader) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 1<<20)

	foundRoot := false

	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}

		sections := strings.SplitN(line, " - ", 2)
		if len(sections) != 2 {
			return errors.New("mountinfo entry has no separator")
		}

		fields := strings.Fields(sections[0])
		if len(fields) < 6 {
			return errors.New("mountinfo entry has incomplete fields")
		}

		if fields[4] != "/" {
			continue
		}

		if foundRoot {
			return errors.New("mountinfo contains multiple root mount entries")
		}
		foundRoot = true

		options := make(map[string]bool)
		for _, option := range strings.Split(fields[5], ",") {
			options[option] = true
		}

		for _, required := range []string{"ro", "nosuid", "nodev"} {
			if !options[required] {
				return fmt.Errorf(
					"root mount is missing required option %q",
					required,
				)
			}
		}

		if options["rw"] {
			return errors.New("root mount unexpectedly has the rw option")
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read mountinfo: %w", err)
	}

	if !foundRoot {
		return errors.New("mountinfo contains no root mount entry")
	}

	return nil
}
