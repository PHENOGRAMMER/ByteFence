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
